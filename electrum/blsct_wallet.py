# -*- coding: utf-8 -*-
#
# Navio BLSCT wallet for Electrum.
#
# BLSCT (confidential) outputs cannot be discovered through scripthash
# subscriptions: amounts are hidden and outputs are addressed to one-time
# keys. Instead, the wallet downloads per-block BLSCT key material from the
# (Navio) electrumx server (blockchain.block.get_range_txs_keys) and
# trial-matches every output against its view key, mirroring navio-core and
# the navio-sdk reference implementation.

import asyncio
import socket
import threading
import time
import unicodedata
from typing import Optional, Dict, Tuple, List, NamedTuple, Sequence, TYPE_CHECKING

from aiorpcx import run_in_thread, ignore_after, RPCError
from aiorpcx.jsonrpc import JSONRPC

from . import util
from . import constants
from .bitcoin import COINBASE_MATURITY
from .i18n import _
from .util import (NetworkJobOnDefaultServer, NotEnoughFunds,
                   UserFacingException, OldTaskGroup, ESocksProxy, event_listener)
from .crypto import pw_encode, pw_decode
from .keystore import KeyStore
from .logging import Logger
from .wallet import (Abstract_Wallet, register_wallet_type, PiechartBalance,
                     register_constructor)
from . import blsct_p2pmsg
from . import blsct_privacy
from . import navio_blsct
from . import stake_delegation
from .navio_blsct import (BlsctKeyRing, SpendableOutput, Recipient, parse_tx_hex,
                          parse_output_hex, ParsedTxOut,
                          MAIN_ACCOUNT, CHANGE_ACCOUNT, STAKING_ACCOUNT,
                          MIN_STAKE_AMOUNT,
                          bip39_entropy_to_mnemonic, bip39_mnemonic_to_entropy)

if TYPE_CHECKING:
    from .network import Network
    from .wallet_db import WalletDB
    from .simple_config import SimpleConfig

DEFAULT_KEYPOOL = 20
GAP_LIMIT = 20
# how many recent block hashes to retain for reorg detection
BLOCK_HASH_RETENTION = 500
# parallel output downloads while scanning (each is a server round trip)
OUTPUT_FETCH_CONCURRENCY = 16
# blockchain.transaction.get_outputs: hashes per request (server max: 250)
# and requests in flight
OUTPUTS_BATCH_SIZE = 250
OUTPUTS_BATCH_CONCURRENCY = 4
# memos navio-core stamps on coinbase outputs (node/miner.cpp): the reward
# and the optional operator-fee share
REWARD_MEMO = 'Reward'
OPERATOR_FEE_MEMO = 'Operator Fee'
COINBASE_MEMOS = (REWARD_MEMO, OPERATOR_FEE_MEMO)


class BlsctKeyStore(KeyStore):
    """Keystore holding the BLSCT master seed (a 32-byte scalar).

    The seed doubles as BIP39 entropy for the 24-word mnemonic. The view key
    and public spend key stay accessible without a password (they are
    required for scanning); only the seed itself is password-protected.
    """
    type = 'blsct'

    def __init__(self, d: dict):
        KeyStore.__init__(self)
        self.seed = d.get('seed')                    # hex str; possibly encrypted
        self.mnemonic = d.get('mnemonic')            # str; possibly encrypted
        self.passphrase = d.get('passphrase') or ''  # BIP39 passphrase; possibly encrypted
        self.view_key_hex = d.get('view_key')        # cleartext (needed to scan)
        self.spend_pub_hex = d.get('spend_pub')      # cleartext (needed to scan)
        self.pw_hash_version = d.get('pw_hash_version', 1)
        self._encrypted = bool(d.get('encrypted', False))

    def dump(self) -> dict:
        return {
            'type': self.type,
            'seed': self.seed,
            'mnemonic': self.mnemonic,
            'passphrase': self.passphrase,
            'view_key': self.view_key_hex,
            'spend_pub': self.spend_pub_hex,
            'pw_hash_version': self.pw_hash_version,
            'encrypted': self._encrypted,
        }

    # -- password handling ---------------------------------------------------

    def may_have_password(self):
        return not self.is_watching_only()

    def has_password(self):
        return self._encrypted

    def check_password(self, password):
        if not self._encrypted:
            if password:
                raise util.InvalidPassword()
            return
        self.get_seed_hex(password)

    def update_password(self, old_password, new_password):
        if self.is_watching_only():
            return  # nothing secret to encrypt; view key must stay cleartext to scan
        self.check_password(old_password)
        if new_password == '':
            new_password = None
        seed = self.get_seed_hex(old_password)
        mnemonic = self.get_mnemonic(old_password)
        passphrase = self.get_passphrase(old_password)
        if new_password:
            self.seed = pw_encode(seed, new_password, version=self.pw_hash_version)
            self.mnemonic = pw_encode(mnemonic, new_password, version=self.pw_hash_version)
            self.passphrase = (pw_encode(passphrase, new_password, version=self.pw_hash_version)
                               if passphrase else '')
            self._encrypted = True
        else:
            self.seed = seed
            self.mnemonic = mnemonic
            self.passphrase = passphrase
            self._encrypted = False

    def get_seed_hex(self, password) -> str:
        if not self._encrypted:
            if password:
                raise util.InvalidPassword()
            return self.seed
        try:
            return pw_decode(self.seed, password, version=self.pw_hash_version)
        except Exception:
            raise util.InvalidPassword()

    def get_seed(self, password) -> str:
        """Electrum convention: 'seed' is the human backup phrase."""
        return self.get_mnemonic(password)

    def get_mnemonic(self, password) -> str:
        if not self._encrypted:
            return self.mnemonic
        try:
            return pw_decode(self.mnemonic, password, version=self.pw_hash_version)
        except Exception:
            raise util.InvalidPassword()

    def get_passphrase(self, password) -> str:
        if not self.passphrase:
            return ''
        if not self._encrypted:
            return self.passphrase
        try:
            return pw_decode(self.passphrase, password, version=self.pw_hash_version)
        except Exception:
            raise util.InvalidPassword()

    # -- KeyStore abstract methods --------------------------------------------

    def has_seed(self):
        return bool(self.mnemonic)

    def is_deterministic(self):
        return True

    def is_watching_only(self):
        # view-key-only keystore: can scan and see balances, cannot spend
        return not bool(self.seed)

    def sign_message(self, sequence, message, password, *, script_type=None) -> bytes:
        raise UserFacingException('message signing is not implemented for BLSCT wallets')

    def decrypt_message(self, sequence, message, password) -> bytes:
        raise UserFacingException('message decryption is not implemented for BLSCT wallets')

    def sign_transaction(self, tx, password):
        # BLSCT transactions are built and signed atomically in
        # Blsct_Wallet.create_blsct_transaction
        raise UserFacingException('use create_blsct_transaction for BLSCT wallets')

    def get_pubkey_derivation(self, pubkey, txinout, *, only_der_suffix=True):
        return None

    def get_pubkey_provider(self, sequence):
        return None

    # deterministic-keystore introspection used by wallet info GUIs;
    # BLSCT keys are not bip32, so there is nothing meaningful to show
    def get_derivation_prefix(self):
        return None

    def get_master_public_key(self):
        return None

    def get_root_fingerprint(self):
        return None

    @classmethod
    def from_seed_hex(cls, seed_hex: str, passphrase: str = '') -> 'BlsctKeyStore':
        ring = BlsctKeyRing(seed_hex, passphrase=passphrase or None)
        mnemonic = bip39_entropy_to_mnemonic(bytes.fromhex(seed_hex))
        return cls({
            'seed': seed_hex,
            'mnemonic': mnemonic,
            'passphrase': passphrase or '',
            'view_key': ring.view_key.serialize(),
            'spend_pub': ring.spend_pub.serialize(),
        })

    @classmethod
    def from_mnemonic(cls, mnemonic: str, passphrase: str = '') -> 'BlsctKeyStore':
        # accepts plain BIP39 or the 26-word Navio birthday variant. Keys
        # derive from the 24-word base either way; the stored backup phrase
        # keeps all 26 words so the displayed seed matches what the user
        # wrote down (including the birthday).
        from .navio_blsct import parse_birthday_mnemonic
        _base, entropy, _birthday = parse_birthday_mnemonic(mnemonic)
        ks = cls.from_seed_hex(entropy.hex(), passphrase=passphrase)
        ks.mnemonic = ' '.join(mnemonic.split())
        return ks

    @classmethod
    def from_view_key(cls, view_key_hex: str, spend_pub_hex: str) -> 'BlsctKeyStore':
        """Watch-only keystore: private view key + public spend key.
        Can scan the chain and recover amounts, but cannot spend."""
        # validate by constructing a scanning ring
        BlsctKeyRing.from_view_key(view_key_hex, spend_pub_hex)
        return cls({
            'view_key': view_key_hex,
            'spend_pub': spend_pub_hex,
        })


# _store_output: leave the stored privacy score as it is
_SCORE_NOT_GIVEN = object()


class BlsctUtxo:
    """Minimal coin object so generic commands (listunspent) can render
    BLSCT outputs."""

    def __init__(self, output_hash: str, d: dict):
        self.output_hash = output_hash
        self.d = d

    def value_sats(self):
        return self.d.get('amount')

    @property
    def address(self):
        return self.d.get('address')

    @property
    def block_height(self):
        return self.d.get('height') or 0

    @property
    def short_id(self):
        return self.output_hash[:10] + '…'

    @property
    def privacy_mbits(self) -> Optional[int]:
        """Privacy score in milli-bits, None if unknown (blsct_privacy)."""
        return self.d.get(blsct_privacy.PRIVACY_KEY)

    @property
    def privacy_bits(self) -> Optional[float]:
        return blsct_privacy.mbits_to_bits(self.privacy_mbits)

    def to_json(self):
        return {
            'output_hash': self.output_hash,
            'tx_hash': self.d.get('tx_hash'),
            'height': self.d.get('height'),
            'value_sats': self.d.get('amount'),
            'memo': self.d.get('memo') or '',
            'address': self.d.get('address'),
            'account': self.d.get('account'),
            'address_index': self.d.get('addr_index'),
            'token_id': self.d.get('token_id'),
            'staked': bool(self.d.get('staked')),
            'coinbase': bool(self.d.get('coinbase')),
            'delegation': self.d.get('delegation'),
            # bits, None when unknown (synced before the score existed)
            'privacy_bits': (None if self.privacy_mbits is None
                             else round(self.privacy_mbits / 1000, 3)),
        }


class Blsct_Wallet(Abstract_Wallet):
    wallet_type = 'blsct'
    txin_type = 'blsct'

    def __init__(self, db: 'WalletDB', *, config: 'SimpleConfig'):
        self.keyring = None  # type: Optional[BlsctKeyRing]
        self._blsct_lock = threading.RLock()
        self._addr_to_pair = {}  # type: Dict[str, Tuple[int, int]]
        # {output_hash: {...}} see _store_output for the schema
        self.blsct_outputs = db.get_dict('blsct_outputs')
        self.blsct_sync = db.get_dict('blsct_sync')
        self._upgrade_privacy_rule()
        self.blsct_synchronizer = None  # type: Optional[BlsctSynchronizer]
        self.cover_puller = None  # type: Optional[blsct_p2pmsg.CandidatePuller]
        # aggregate txid -> PendingAggregate, for the broadcast fallback
        self._pending_aggregates = {}  # type: Dict[str, PendingAggregate]
        # serving: coins out in a live candidate (output hash -> expiry), and
        # when each candidate was served (for the hourly budget)
        self._served_inputs = {}  # type: Dict[str, float]
        self._served_times = []  # type: List[float]
        self._serve_lock = threading.Lock()
        Abstract_Wallet.__init__(self, db, config=config)
        self._rebuild_address_index()
        self._ensure_addresses()

    # Version of the privacy-score rule the stored scores follow. 4.9.18
    # scored a payment to us inside an aggregate as 0; from rule 2 every
    # output of ours in a tx spending our coins takes the tx score.
    PRIVACY_RULE = 2

    def _upgrade_privacy_rule(self):
        """Scores stored under an older rule cannot be fixed in place (the
        tx inputs are not kept), so rescan once to recompute them."""
        if self.blsct_sync.get('privacy_rule') == self.PRIVACY_RULE:
            return
        if any(blsct_privacy.PRIVACY_KEY in d for d in self.blsct_outputs.values()):
            self.blsct_sync['rescan_requested'] = True
        self.blsct_sync['privacy_rule'] = self.PRIVACY_RULE

    # ------------------------------------------------------------------ setup

    def load_keystore(self):
        d = self.db.get('keystore')
        if not d or d.get('type') != 'blsct':
            raise Exception('missing/invalid blsct keystore')
        self.keystore = BlsctKeyStore(d)
        if not self.keystore._encrypted and self.keystore.seed:
            self.keyring = BlsctKeyRing(self.keystore.seed,
                                        passphrase=self.keystore.passphrase or None)
        elif self.keystore.view_key_hex and self.keystore.spend_pub_hex:
            # encrypted keystore: scan with the cleartext view key; the full
            # (spending) ring is derived from the seed at signing time
            self.keyring = BlsctKeyRing.from_view_key(
                self.keystore.view_key_hex, self.keystore.spend_pub_hex)
        else:
            raise UserFacingException(
                'BLSCT keystore is encrypted and missing scanning keys')

    def save_keystore(self):
        self.db.put('keystore', self.keystore.dump())

    def _update_password_for_keystore(self, old_pw, new_pw):
        if self.keystore and self.keystore.may_have_password():
            self.keystore.update_password(old_pw, new_pw)
            self.save_keystore()

    def _rebuild_address_index(self):
        counts = self.db.get('blsct_addr_counts') or {'main': DEFAULT_KEYPOOL,
                                                      'change': 5}
        self.db.put('blsct_addr_counts', counts)
        self.keyring.ensure_keypool(MAIN_ACCOUNT, counts['main'] + GAP_LIMIT)
        self.keyring.ensure_keypool(CHANGE_ACCOUNT, counts['change'] + GAP_LIMIT)
        self.keyring.ensure_keypool(STAKING_ACCOUNT, GAP_LIMIT)

    def _ensure_addresses(self):
        """Mirror derived addresses into the db receiving/change lists so
        generic address commands work."""
        counts = self.db.get('blsct_addr_counts')
        recv = self.db.get_dict('addresses').get('receiving')
        chg = self.db.get_dict('addresses').get('change')
        while len(recv) < counts['main']:
            recv.append(self.keyring.address(MAIN_ACCOUNT, len(recv)))
        while len(chg) < counts['change']:
            chg.append(self.keyring.address(CHANGE_ACCOUNT, len(chg)))
        self._addr_to_pair = {}
        for i, a in enumerate(recv):
            self._addr_to_pair[a] = (MAIN_ACCOUNT, i)
        for i, a in enumerate(chg):
            self._addr_to_pair[a] = (CHANGE_ACCOUNT, i)

    def synchronize(self):
        return 0

    def is_watching_only(self):
        return self.keystore.is_watching_only()

    def has_seed(self):
        return self.keystore.has_seed()

    def get_seed(self, password):
        return self.keystore.get_mnemonic(password)

    def get_seed_type(self):
        return 'blsct'

    def get_fingerprint(self):
        return self.keyring.view_key.serialize()[:16]

    def check_address_for_corruption(self, addr):
        pass

    # ------------------------------------------------------------- addresses

    def get_receiving_addresses(self, *, slice_start=None, slice_stop=None):
        return list(self.db.get_dict('addresses')['receiving'])[slice_start:slice_stop]

    def get_change_addresses(self, *, slice_start=None, slice_stop=None):
        return list(self.db.get_dict('addresses')['change'])[slice_start:slice_stop]

    def get_addresses(self):
        return self.get_receiving_addresses() + self.get_change_addresses()

    def is_mine(self, address) -> bool:
        return address in self._addr_to_pair

    def get_address_index(self, address):
        return self._addr_to_pair.get(address)

    def get_address_path_str(self, address):
        pair = self._addr_to_pair.get(address)
        return f'blsct/{pair[0]}/{pair[1]}' if pair else None

    def get_redeem_script(self, address):
        return None

    def get_witness_script(self, address):
        return None

    def get_txin_type(self, address):
        return 'blsct'

    def get_public_keys(self, address):
        return []

    def get_public_key(self, address):
        return None

    def pubkeys_to_address(self, pubkeys):
        return None

    def derive_pubkeys(self, c, i):
        return []

    def _add_input_sig_info(self, txin, address, *, only_der_suffix):
        pass

    def get_all_known_addresses_beyond_gap_limit(self):
        return set()

    def create_new_address(self, for_change: bool = False) -> str:
        with self._blsct_lock:
            counts = self.db.get('blsct_addr_counts')
            key = 'change' if for_change else 'main'
            account = CHANGE_ACCOUNT if for_change else MAIN_ACCOUNT
            index = counts[key]
            counts[key] = index + 1
            self.db.put('blsct_addr_counts', dict(counts))
            addr = self.keyring.address(account, index)
            lst = self.db.get_dict('addresses')['change' if for_change else 'receiving']
            lst.append(addr)
            self._addr_to_pair[addr] = (account, index)
            self.keyring.ensure_keypool(account, index + 1 + GAP_LIMIT)
            self.save_db()
            return addr

    def is_used(self, address) -> bool:
        pair = self._addr_to_pair.get(address)
        if pair is None:
            return False
        account, index = pair
        for d in self.blsct_outputs.values():
            if d.get('account') == account and d.get('addr_index') == index:
                return True
        return False

    def get_unused_addresses(self) -> Sequence[str]:
        return [addr for addr in self.get_receiving_addresses()
                if not self.is_used(addr)]

    def get_unused_address(self) -> Optional[str]:
        addrs = self.get_unused_addresses()
        if addrs:
            return addrs[0]
        return self.create_new_address(False)

    def get_receiving_address(self) -> str:
        return self.get_unused_address()

    # --------------------------------------------------------------- balance

    @staticmethod
    def _is_coinbase_output(d: dict) -> bool:
        # outputs recorded before the flag existed are recognised by the
        # memo navio-core stamps on coinbase outputs
        return bool(d.get('coinbase')) or d.get('memo') in COINBASE_MEMOS

    def _is_mature(self, d: dict, local_height: Optional[int] = None) -> bool:
        """Consensus lets a coinbase output be spent once the spending
        block is COINBASE_MATURITY blocks past it (bad-txns-premature-spend-
        of-coinbase otherwise). A tx built now lands at local_height + 1."""
        if not self._is_coinbase_output(d):
            return True
        height = d.get('height', 0)
        if height <= 0:
            return False
        if local_height is None:
            local_height = self.network.get_local_height() if self.network else 0
        return local_height + 1 - height >= COINBASE_MATURITY

    def get_balance(self, **kwargs) -> Tuple[int, int, int]:
        confirmed = unconfirmed = unmatured = 0
        local_height = self.network.get_local_height() if self.network else 0
        with self._blsct_lock:
            for d in self.blsct_outputs.values():
                if d.get('spent_by'):
                    continue
                if d.get('token_id'):
                    continue  # token balances tracked separately
                if d.get('height', 0) <= 0:
                    unconfirmed += d['amount']
                elif not self._is_mature(d, local_height):
                    unmatured += d['amount']
                else:
                    confirmed += d['amount']
        return confirmed, unconfirmed, unmatured

    def get_addr_balance(self, address):
        pair = self._addr_to_pair.get(address)
        c = u = 0
        if pair:
            with self._blsct_lock:
                for d in self.blsct_outputs.values():
                    if d.get('spent_by') or d.get('token_id'):
                        continue
                    if (d.get('account'), d.get('addr_index')) != pair:
                        continue
                    if d.get('height', 0) > 0:
                        c += d['amount']
                    else:
                        u += d['amount']
        return c, u, 0

    def get_spendable_balance_sat(self, **kwargs) -> int:
        return sum(c.d['amount'] for c in self.get_spendable_coins())

    def get_frozen_balance(self) -> Tuple[int, int, int]:
        # freezing coins/addresses is not supported for BLSCT outputs
        return 0, 0, 0

    def is_frozen_coin(self, utxo) -> bool:
        return False

    def get_utxos(self, domain=None, **kwargs):
        """Unspent NAV coins; with `domain` (addresses), only coins on those."""
        domain = set(domain) if domain is not None else None
        utxos = []
        with self._blsct_lock:
            for ohash, d in self.blsct_outputs.items():
                if d.get('spent_by') or d.get('token_id'):
                    continue
                if domain is not None and d.get('address') not in domain:
                    continue
                utxos.append(BlsctUtxo(ohash, dict(d)))
        return utxos

    def get_spendable_coins(self, domain=None, **kwargs):
        # staked commitments are locked for staking; they are spent via
        # unstaking (create_unstake_transaction), never as regular inputs.
        # Coinbase rewards must reach COINBASE_MATURITY first.
        local_height = self.network.get_local_height() if self.network else 0
        return [u for u in self.get_utxos()
                if u.d.get('height', 0) > 0 and not u.d.get('staked')
                and self._is_mature(u.d, local_height)]

    def get_staked_outputs(self):
        """Unspent staked commitments (confirmed and unconfirmed)."""
        return [u for u in self.get_utxos() if u.d.get('staked')]

    # -------------------------------------------------------------- tokens

    _NFT_NO_SUBID = 'ffffffffffffffff'  # subid of fungible outputs (-1 le)

    @classmethod
    def _is_nft_token_id(cls, token_id_hex: str) -> bool:
        return len(token_id_hex) == 80 and token_id_hex[64:] != cls._NFT_NO_SUBID

    def get_token_utxos(self, token_id_hex: Optional[str] = None):
        """Unspent token outputs, optionally filtered to one token id."""
        utxos = []
        with self._blsct_lock:
            for ohash, d in self.blsct_outputs.items():
                if d.get('spent_by') or not d.get('token_id') or d.get('staked'):
                    continue
                if token_id_hex and d['token_id'] != token_id_hex:
                    continue
                utxos.append(BlsctUtxo(ohash, dict(d)))
        return utxos

    def get_token_balances(self) -> Dict[str, int]:
        """{token_id_hex: amount} over unspent fungible token outputs."""
        balances = {}  # type: Dict[str, int]
        for u in self.get_token_utxos():
            tid = u.d['token_id']
            if self._is_nft_token_id(tid):
                continue
            balances[tid] = balances.get(tid, 0) + u.d['amount']
        return balances

    def get_nfts(self) -> List[dict]:
        """Unspent NFT outputs (token outputs with a concrete subid)."""
        nfts = []
        for u in self.get_token_utxos():
            tid = u.d['token_id']
            if not self._is_nft_token_id(tid):
                continue
            nfts.append({
                'token_id': tid,
                'token': tid[:64],
                'subid': int.from_bytes(bytes.fromhex(tid[64:]), 'little'),
                'amount': u.d['amount'],
                'output_hash': u.output_hash,
                'height': u.d.get('height', 0),
                'memo': u.d.get('memo', ''),
            })
        nfts.sort(key=lambda n: (n['token'], n['subid']))
        return nfts

    def create_token_transaction(self, token_id_hex: str,
                                 recipients: Sequence[Tuple[str, int, str]],
                                 password=None,
                                 fixed_fee: Optional[int] = None):
        """Send a token (or an NFT: amount 1 of an NFT token id).
        The fee is paid in NAV from the wallet's spendable coins.
        Returns navio_blsct.BuiltTx."""
        utxos, recs, _fee = self._plan_token_send(token_id_hex, recipients)
        keyring = self._spending_keyring(password)
        return navio_blsct.build_signed_tx(
            keyring, utxos, recs, fixed_fee=fixed_fee,
            transcript_v2=self._wants_transcript_v2())

    def _plan_token_send(self, token_id_hex: str,
                         recipients: Sequence[Tuple[str, int, str]]):
        total_out = sum(a for (_, a, _) in recipients)
        # token inputs
        token_coins = [u for u in self.get_token_utxos(token_id_hex)
                       if u.d.get('height', 0) > 0]
        token_coins.sort(key=lambda c: -c.d['amount'])
        t_selected = []
        t_amt = 0
        for c in token_coins:
            if t_amt >= total_out:
                break
            t_selected.append(c)
            t_amt += c.d['amount']
        if t_amt < total_out:
            raise NotEnoughFunds()
        # NAV inputs for the fee
        nav_coins = self.get_spendable_coins()
        nav_coins.sort(key=lambda c: -c.d['amount'])
        est_fee = lambda n: (n + len(recipients) + 4) * navio_blsct.DEFAULT_FEE_PER_COMPONENT
        n_selected = []
        n_amt = 0
        for c in nav_coins:
            if n_amt >= est_fee(len(t_selected) + len(n_selected)):
                break
            n_selected.append(c)
            n_amt += c.d['amount']
        if n_amt < est_fee(len(t_selected) + len(n_selected)):
            raise NotEnoughFunds()
        utxos = ([self._coin_to_spendable(c) for c in t_selected]
                 + [self._coin_to_spendable(c) for c in n_selected])
        recs = [Recipient(addr, amount, memo or '', token_id_hex=token_id_hex)
                for (addr, amount, memo) in recipients]
        return utxos, recs, est_fee(len(t_selected) + len(n_selected))

    def get_token_display_name(self, token_id_hex: str) -> str:
        names = self.db.get('blsct_token_names') or {}
        name = names.get(token_id_hex) or names.get(token_id_hex[:64])
        return name or (token_id_hex[:16] + '...')

    def _remember_token_name(self, token_id_hex: str, name: str):
        names = self.db.get('blsct_token_names') or {}
        if names.get(token_id_hex[:64]) != name:
            names[token_id_hex[:64]] = name
            self.db.put('blsct_token_names', names)

    def get_created_tokens(self) -> Dict[str, dict]:
        """Tokens/collections created by this wallet, keyed by the token's
        public key (hex). A wallet can create any number of tokens; each
        token key is derived from the seed's master token key and the
        token's metadata + total supply (navio-core KeyMan::GetTokenKey)."""
        # deep-convert: db.get returns StoredDicts (not deepcopy-able),
        # and we hand this dict back to db.put after modifying it
        def plain(o):
            if isinstance(o, dict):
                return {k: plain(v) for k, v in o.items()}
            if isinstance(o, (list, tuple)):
                return [plain(v) for v in o]
            return o
        tokens = plain(dict(self.db.get('blsct_tokens') or {}))
        legacy = plain(dict(self.db.get('blsct_token_meta') or {})) or None
        if legacy and not tokens:
            # migrate the old single-token record
            try:
                pub = self.keyring.token_pubkey_for(
                    legacy.get('metadata') or {}, legacy.get('total_supply') or 0)
                key = pub.serialize()
                key = key.hex() if isinstance(key, bytes) else key
            except Exception:
                key = 'legacy'
            tokens[key] = dict(legacy)
            self.db.put('blsct_tokens', tokens)
        return tokens

    def _resolve_created_token(self, token: Optional[str]) -> Tuple[str, dict]:
        tokens = self.get_created_tokens()
        if not tokens:
            raise UserFacingException('this wallet has not created any tokens')
        if token:
            t = token.lower()
            for key, entry in tokens.items():
                if t in (key.lower(), (entry.get('token_id') or '').lower(),
                         (entry.get('metadata') or {}).get('name', '').lower()):
                    return key, entry
            raise UserFacingException(f'unknown token: {token}')
        if len(tokens) == 1:
            return next(iter(tokens.items()))
        names = ', '.join((e.get('metadata') or {}).get('name', k[:16])
                          for k, e in tokens.items())
        raise UserFacingException(
            f'this wallet created several tokens ({names}); specify which one')

    def create_token(self, metadata: Dict[str, str], total_supply: int,
                     is_nft: bool = False, password=None):
        """Create a token / NFT collection. A wallet can create many; the
        per-token key is derived from the seed and the token's metadata +
        supply, so the same metadata always maps to the same token.
        Returns BuiltTx."""
        keyring = self._spending_keyring(password)
        coins = self.get_spendable_coins()
        coins.sort(key=lambda c: -c.d['amount'])
        est = 4 * navio_blsct.DEFAULT_FEE_PER_COMPONENT
        selected, amt = [], 0
        for c in coins:
            if amt >= est:
                break
            selected.append(c)
            amt += c.d['amount']
        if amt < est:
            raise NotEnoughFunds()
        built = navio_blsct.build_create_token_tx(
            keyring, [self._coin_to_spendable(c) for c in selected],
            metadata, total_supply, is_nft)
        tokens = self.get_created_tokens()
        pub = keyring.token_pubkey_for(metadata, total_supply)
        key = pub.serialize()
        key = key.hex() if isinstance(key, bytes) else key
        tokens[key] = {
            'metadata': dict(metadata or {}),
            'total_supply': int(total_supply),
            'is_nft': bool(is_nft),
            'create_txid': built.txid,
            'token_id': None,  # learned from the first mint output
        }
        self.db.put('blsct_tokens', tokens)
        return built

    def _mint_common(self, build, password, token_entry_key=None):
        keyring = self._spending_keyring(password)
        coins = self.get_spendable_coins()
        coins.sort(key=lambda c: -c.d['amount'])
        est = 4 * navio_blsct.DEFAULT_FEE_PER_COMPONENT
        selected, amt = [], 0
        for c in coins:
            if amt >= est:
                break
            selected.append(c)
            amt += c.d['amount']
        if amt < est:
            raise NotEnoughFunds()
        built = build(keyring, [self._coin_to_spendable(c) for c in selected])
        # learn the token id from the mint output and bind the stored metadata
        try:
            parsed = navio_blsct.parse_tx_hex(built.raw_hex)
            for out in parsed.outputs:
                if out.token_id and out.token_id != bytes(32):
                    tid = (out.token_id.hex()
                           + out.token_nft_id.to_bytes(8, 'little', signed=True).hex())
                    tokens = self.get_created_tokens()
                    entry = tokens.get(token_entry_key) if token_entry_key else None
                    if entry is not None:
                        entry['token_id'] = out.token_id.hex()
                        self.db.put('blsct_tokens', tokens)
                    meta = (entry or {}).get('metadata') or {}
                    if meta.get('name'):
                        self._remember_token_name(tid, meta['name'])
                    break
        except Exception:
            self.logger.exception('could not extract token id from mint tx')
        return built

    def mint_token(self, dest_address: str, amount: int, password=None,
                   token: Optional[str] = None):
        """Mint units of one of this wallet's fungible tokens. `token`
        selects by name, token id, or token public key; may be omitted when
        the wallet created exactly one token. Returns BuiltTx."""
        key, entry = self._resolve_created_token(token)
        return self._mint_common(
            lambda keyring, utxos: navio_blsct.build_mint_token_tx(
                keyring, utxos, dest_address, amount,
                token_key=keyring.token_key_for(
                    entry.get('metadata') or {}, entry.get('total_supply') or 0)),
            password, token_entry_key=key)

    def mint_nft(self, dest_address: str, nft_id: int,
                 metadata: Dict[str, str], password=None,
                 token: Optional[str] = None):
        """Mint one NFT of one of this wallet's collections. `metadata` is
        the NFT item's own metadata; `token` selects the collection (name,
        token id, or public key), optional when there is exactly one.
        Returns BuiltTx."""
        key, entry = self._resolve_created_token(token)
        return self._mint_common(
            lambda keyring, utxos: navio_blsct.build_mint_nft_tx(
                keyring, utxos, dest_address, nft_id, metadata,
                token_key=keyring.token_key_for(
                    entry.get('metadata') or {}, entry.get('total_supply') or 0)),
            password, token_entry_key=key)

    def get_staking_rewards_sat(self) -> int:
        """Total staking rewards ever received: our coinbase outputs (the
        block reward, and an operator-fee share if we stake for others),
        spent ones included. The staker pays the reward to whatever
        destination it chooses, so the receiving sub-account says nothing;
        the coinbase marks it, as in the history ("Reward")."""
        with self._blsct_lock:
            return sum(d['amount'] for d in self.blsct_outputs.values()
                       if not d.get('token_id') and not d.get('staked')
                       and self._is_coinbase_output(d))

    def get_staked_balance_sat(self) -> int:
        return sum(u.d['amount'] for u in self.get_staked_outputs())

    def get_balances_for_piechart(self) -> PiechartBalance:
        """Split the confirmed balance into staked (locked commitments) and
        unstaked so the GUI can show both."""
        c, u, x = self.get_balance()
        staked = sum(u_.d['amount'] for u_ in self.get_staked_outputs()
                     if u_.d.get('height', 0) > 0)
        return PiechartBalance(
            confirmed=c - staked,
            unconfirmed=u,
            unmatured=x,
            frozen=0,
            lightning=0,
            lightning_frozen=0,
            staked=staked,
        )

    # --------------------------------------------------------------- history

    def get_history_items(self) -> List[dict]:
        """Synthesize a wallet history from the recorded outputs.
        One item per txid: received minus spent. Block rewards are the
        exception: a received output carrying the coinbase's "Reward" memo
        is always its own item, even when the block aggregated the reward
        with other outputs of ours under the same txid.

        A transaction that spends our coins and pays the same amount back to
        us is left out: that is one of our coins used as a fee-0 cover in
        another wallet's aggregated send (the aggregator pays the fee), not
        a payment. Our own self-transfers pay a fee, so they still show."""
        events = {}
        with self._blsct_lock:
            for ohash, d in self.blsct_outputs.items():
                if d.get('token_id'):
                    continue  # token amounts are not NAV; shown in the tokens view
                rtx = d.get('tx_hash')
                if rtx:
                    key = (rtx, 'reward') if d.get('memo') == REWARD_MEMO else rtx
                    ev = events.setdefault(key, {'height': d.get('height', 0), 'delta': 0, 'memos': [],
                                                 'recv_hashes': [], 'spent_ref': None, 'n_spent': 0})
                    ev['delta'] += d['amount']
                    ev['height'] = d.get('height', 0)
                    ev['recv_hashes'].append(ohash)
                    if d.get('memo'):
                        ev['memos'].append(d['memo'])
                stx = d.get('spent_by')
                if stx:
                    ev = events.setdefault(stx, {'height': d.get('spent_height', 0), 'delta': 0, 'memos': [],
                                                 'recv_hashes': [], 'spent_ref': None, 'n_spent': 0})
                    ev['delta'] -= d['amount']
                    ev['n_spent'] += 1
                    ev['height'] = d.get('spent_height', 0)
                    if d.get('spent_ref') and not ev['spent_ref']:
                        ev['spent_ref'] = d['spent_ref']
        items = []
        used_refs = set()
        # reward items first so they keep their own output hash as reference
        ordered = sorted(events.items(), key=lambda kv: not isinstance(kv[0], tuple))
        for key, ev in ordered:
            txid = key[0] if isinstance(key, tuple) else key
            if ev['delta'] == 0 and ev['n_spent'] and ev['recv_hashes']:
                continue  # our coin served as an aggregation cover
            # user-facing reference: an output hash, not the txid. BLSCT
            # txids mutate when a block aggregates transactions; output
            # hashes are stable, and navio-core references transactions
            # the same way. Outgoing: the destination output hash recorded
            # when the tx was built/seen; incoming: our received output.
            candidates = []
            if ev['delta'] < 0 and ev['spent_ref']:
                candidates.append(ev['spent_ref'])
            candidates.extend(sorted(ev['recv_hashes']))
            if ev['spent_ref']:
                candidates.append(ev['spent_ref'])
            candidates.append(txid)
            # the reward item and the rest of the same aggregated tx must
            # not share a reference (the history view is keyed by it)
            ref = next((c for c in candidates if c not in used_refs), txid + ':rest')
            used_refs.add(ref)
            items.append({
                'txid': ref,
                'height': ev['height'],
                'amount_sat': ev['delta'],
                'memos': ev['memos'],
            })
        items.sort(key=lambda x: (x['height'] if x['height'] > 0 else 10**9))
        return items

    def _wants_transcript_v2(self) -> bool:
        """True when the next block is at or above the network's BLSCT
        range-proof v2 activation height, so newly built outputs must use the
        v2 transcript and stamp BLSCT_PROOF_V2_MARKER. Below the gate (and on
        nets where it is dormant) this is False and we keep emitting v1."""
        local_height = self.network.get_local_height() if self.network else 0
        return (local_height + 1) >= constants.net.BLSCT_PROOF_V2_HEIGHT

    def get_detailed_history(self, from_timestamp=None, to_timestamp=None,
                             fx=None, show_addresses=False,
                             from_height=None, to_height=None):
        items = self.get_history_items()
        local_height = self.network.get_local_height() if self.network else 0
        out = []
        for it in items:
            if from_height is not None and it['height'] < from_height:
                continue
            if to_height is not None and it['height'] > to_height:
                continue
            out.append({
                'txid': it['txid'],
                'height': it['height'],
                'confirmations': max(0, local_height - it['height'] + 1) if it['height'] > 0 else 0,
                'value': str(util.Satoshis(it['amount_sat'])),
                'memos': it['memos'],
            })
        end_balance = sum(self.get_balance())
        return {'transactions': out,
                'end_balance': str(util.Satoshis(end_balance))}

    def get_onchain_history(self, *, domain=None):
        for it in self.get_history_items():
            yield {
                'txid': it['txid'],
                'tx_hash': it['txid'],
                'height': it['height'],
                'amount_sat': it['amount_sat'],
            }

    def is_onchain_invoice_paid(self, invoice) -> Tuple[bool, Optional[int]]:
        """Payment detection for receive requests: sum our recorded outputs
        to the request address (the base implementation walks adb structures
        a BLSCT wallet does not populate)."""
        addr = invoice.get_address()
        if not addr:
            return False, None
        amount_sat = invoice.get_amount_sat() or 0
        local_height = self.network.get_local_height() if self.network else 0
        total = 0
        confs = []
        with self._blsct_lock:
            for d in self.blsct_outputs.values():
                if d.get('address') != addr or d.get('token_id'):
                    continue
                total += d['amount']
                h = d.get('height') or 0
                confs.append(max(0, local_height - h + 1) if h > 0 else 0)
        if total <= 0 or (amount_sat and total < amount_sat):
            return False, None
        return True, (min(confs) if confs else 0)

    def _on_incoming_output(self, *, address: str, amount: int, account: int,
                            staked: bool, token_id: Optional[str],
                            near_tip: bool):
        """Called by the synchronizer when a new output of ours is recorded."""
        if account != MAIN_ACCOUNT or staked or token_id:
            return
        try:
            req = self.get_request_by_addr(address)
            if req:
                util.trigger_callback(
                    'request_status', self, req.get_id(), self.get_invoice_status(req))
        except Exception:
            self.logger.exception('request status update failed')
        if near_tip:
            # live payment (not initial catch-up scan): notify the GUI
            util.trigger_callback('blsct_payment_received', self, address, amount)

    def get_tx_status(self, tx_hash, tx_mined_info):
        # raw txs are not stored locally, so the base implementation would
        # report unconfirmed txs as "unknown"
        if tx_mined_info.conf == 0:
            return 0, _('Unconfirmed')
        return super().get_tx_status(tx_hash, tx_mined_info)

    def get_num_parents(self, txid: str):
        # no public parent-tx graph for confidential outputs
        return None

    def get_tx_parents(self, txid: str):
        return {}

    def _header_timestamp(self, height: int) -> Optional[int]:
        """Timestamp of the block at `height`, from the locally stored
        header chain (None if unconfirmed or header not downloaded yet)."""
        if height <= 0 or not self.network:
            return None
        header = self.network.blockchain().read_header(height)
        return header.get('timestamp') if header else None

    def get_full_history(self, *, fx=None, onchain_domain=None,
                         include_lightning=True):
        """Qt/QML history model entry point. The Abstract_Wallet version
        walks adb/lightning structures a BLSCT wallet does not have, so
        synthesize the same shape from our recorded outputs."""
        from .util import OrderedDictWithIndex, Satoshis, timestamp_to_datetime
        local_height = self.network.get_local_height() if self.network else 0
        out = OrderedDictWithIndex()
        for it in self.get_history_items():
            height = it['height']
            conf = max(0, local_height - height + 1) if height > 0 else 0
            amount = Satoshis(it['amount_sat'])
            timestamp = self._header_timestamp(height)
            out[it['txid']] = {
                'txid': it['txid'],
                'lightning': False,
                'incoming': it['amount_sat'] > 0,
                'complete': True,
                'value': amount,
                'bc_value': amount,
                'ln_value': Satoshis(0),
                'timestamp': timestamp,
                'date': timestamp_to_datetime(timestamp),
                'height': height,
                'confirmations': conf,
                'label': ', '.join(it.get('memos') or []),
                'fee_sat': None,
                'monotonic_timestamp': timestamp,
            }
        return out

    # ------------------------------------------------------------ networking

    async def main_loop(self):
        self.logger.info("starting blsct wallet taskgroup.")
        try:
            async with self.taskgroup as group:
                await group.spawn(asyncio.Event().wait)  # run forever
                if self._p2p_enabled():
                    await group.spawn(self._run_cover_puller())
        except Exception:
            self.logger.exception("taskgroup died.")
        finally:
            util.trigger_callback('wallet_updated', self)
            self.logger.info("taskgroup stopped.")

    def start_network(self, network):
        assert self.network is None, "already started"
        self.taskgroup = OldTaskGroup()
        self.network = network
        if network:
            asyncio.run_coroutine_threadsafe(self.main_loop(), network.asyncio_loop)
            self.blsct_synchronizer = BlsctSynchronizer(self, network)

    async def stop(self):
        self.unregister_callbacks()
        if self.cover_puller:
            self.cover_puller.stop()
        try:
            async with ignore_after(5):
                if self.blsct_synchronizer:
                    await self.blsct_synchronizer.stop()
                    self.blsct_synchronizer = None
                if self.network:
                    self.network = None
                if self.taskgroup:
                    await self.taskgroup.cancel_remaining()
                    self.taskgroup = None
                await self.adb.stop()
        finally:
            self.save_db()

    def is_up_to_date(self) -> bool:
        return self._up_to_date

    def request_blsct_rescan(self):
        """Scan the chain again from the wallet's creation height. Coins
        already stored are kept and not downloaded again; their privacy
        scores (and spent state) are recomputed from each block's inputs,
        which fills in the scores of coins synced before the score existed.
        Picked up by the synchronizer at its next pass."""
        self.blsct_sync['rescan_requested'] = True
        self.set_blsct_up_to_date(False)

    def num_unscored_coins(self) -> int:
        """Unspent coins whose privacy score is unknown."""
        return sum(1 for u in self.get_utxos() if u.privacy_mbits is None)

    def set_blsct_up_to_date(self, b: bool):
        self._up_to_date = b
        if b:
            self.save_db()
        util.trigger_callback('wallet_updated', self)
        util.trigger_callback('status')

    # ----------------------------------------------------- output bookkeeping

    def _store_output(self, output_hash: str, *, tx_hash: str, height: int,
                      amount: int, gamma_hex: str, blinding_key_hex: str,
                      account: int, addr_index: int, memo: str,
                      token_id: Optional[str], staked: bool = False,
                      delegation: Optional[dict] = None,
                      coinbase: bool = False,
                      privacy_mbits=_SCORE_NOT_GIVEN):
        """`privacy_mbits`: the output's privacy score computed from the
        containing tx (None = unknown). Given for every (re)sync of the tx,
        so a later view (the block's, after mempool) replaces the score."""
        with self._blsct_lock:
            existing = self.blsct_outputs.get(output_hash)
            if existing:
                existing['tx_hash'] = tx_hash
                existing['height'] = height
                if coinbase:
                    existing['coinbase'] = True
                self._set_privacy_score(existing, privacy_mbits)
                return
            self.blsct_outputs[output_hash] = {
                'tx_hash': tx_hash,
                'height': height,
                'amount': amount,
                'gamma': gamma_hex,
                'blinding_key': blinding_key_hex,
                'account': account,
                'addr_index': addr_index,
                'address': self.keyring.address(account, addr_index),
                'memo': memo or '',
                'token_id': token_id,
                'staked': staked,
                # {'delegate_key': hex, 'reward_address': str} for outputs
                # whose stake is delegated to a third-party staker
                'delegation': delegation,
                # output of a coinbase tx: spendable only after COINBASE_MATURITY
                'coinbase': coinbase,
                'spent_by': None,
                'spent_height': None,
            }
            self._set_privacy_score(self.blsct_outputs[output_hash], privacy_mbits)

    @staticmethod
    def _set_privacy_score(d: dict, mbits):
        if mbits is _SCORE_NOT_GIVEN:
            return
        if mbits is None:
            d.pop(blsct_privacy.PRIVACY_KEY, None)
        else:
            d[blsct_privacy.PRIVACY_KEY] = int(mbits)

    def privacy_context(self, input_hashes: Sequence[str],
                        created_hashes: Sequence[str] = ()) -> blsct_privacy.TxPrivacy:
        """Privacy context of a tx with these inputs (spent output hashes,
        ours and foreign) and outputs, to score its outputs of ours."""
        with self._blsct_lock:
            return blsct_privacy.TxPrivacy(list(input_hashes), self.blsct_outputs,
                                           created_hashes)

    def privacy_score_for_inputs(self, input_hashes: Sequence[str],
                                 created_hashes: Sequence[str] = ()) -> Optional[int]:
        """Score (milli-bits) of a tx with these inputs: what every output of
        ours in it gets."""
        return self.privacy_context(input_hashes, created_hashes).tx_mbits

    def _score_stored_output(self, ctx: Optional[blsct_privacy.TxPrivacy], d: dict):
        """-> privacy score of stored output `d` in the tx `ctx` describes,
        or _SCORE_NOT_GIVEN without a context."""
        if ctx is None:
            return _SCORE_NOT_GIVEN
        return ctx.score_output()

    def coins_privacy_mbits(self, output_hashes: Sequence[str]) -> List[Optional[int]]:
        with self._blsct_lock:
            return [(self.blsct_outputs.get(h) or {}).get(blsct_privacy.PRIVACY_KEY)
                    for h in output_hashes]

    def send_result_privacy_mbits(self, output_hashes: Sequence[str]) -> Optional[int]:
        """Score the new outputs of a plain send spending these coins will
        get: the lowest input score. Aggregation with covers adds to it."""
        return blsct_privacy.result_mbits(self.coins_privacy_mbits(output_hashes))

    def privacy_mix_warning(self, output_hashes: Sequence[str]) -> Optional[str]:
        """Warning text when manually selected coins' privacy scores differ
        by more than 1 bit (spending them together links them)."""
        scores = self.coins_privacy_mbits(output_hashes)
        if not blsct_privacy.spread_exceeds(scores):
            return None
        known = [m for m in scores if m is not None]
        return _('The selected coins have privacy scores from {} to {} bits. '
                 'Spending them together lowers the result to the smallest.').format(
            blsct_privacy.format_bits(min(known)), blsct_privacy.format_bits(max(known)))

    def _classify_output(self, parsed: ParsedTxOut) -> Tuple[bool, Optional[dict]]:
        """Detect whether a (recovered, ours) output is a staked commitment
        and, if so, whether it carries a cold-staking delegation we can
        recover with our view key."""
        s = parsed.script
        # CTxOut::IsStakedCommitment(): OP_STAKED_COMMITMENT OP_PUSHDATA2
        # <proof> OP_TRUE
        staked = (len(s) > 7 and s[0] == 0xb9 and s[1] == 0x4d and s[-1] == 0x51)
        delegation = None
        if staked and parsed.vdata:
            blob = stake_delegation.data_from_predicate(parsed.vdata)
            if blob is not None and stake_delegation.is_delegation_data(blob):
                try:
                    nonce_obj = self.keyring.calc_nonce(parsed.blinding_key.hex())
                    nonce = bytes.fromhex(nonce_obj.get_point().serialize())
                    req = stake_delegation.recover_owner_info(blob, nonce)
                except Exception:
                    self.logger.exception('could not decode delegation payload')
                    req = None
                if req is not None:
                    delegation = {
                        'delegate_key': req.delegate_key.hex(),
                        'reward_address': req.reward_address,
                    }
        return staked, delegation

    def _mark_spent(self, output_hash: str, tx_hash: str, height: int,
                    ref: Optional[str] = None):
        with self._blsct_lock:
            d = self.blsct_outputs.get(output_hash)
            if d is not None:
                d['spent_by'] = tx_hash
                d['spent_height'] = height
                # stable reference for the spending tx: the destination
                # output hash. BLSCT txids mutate when a block aggregates
                # transactions; output hashes do not. First write wins so
                # the reference recorded at broadcast survives confirmation.
                if ref and not d.get('spent_ref'):
                    d['spent_ref'] = ref

    def _unspend_above(self, height: int):
        with self._blsct_lock:
            for ohash in list(self.blsct_outputs.keys()):
                d = self.blsct_outputs[ohash]
                if d.get('height', 0) > height:
                    self.blsct_outputs.pop(ohash)
                    continue
                if d.get('spent_by') and (d.get('spent_height') or 0) > height:
                    d['spent_by'] = None
                    d['spent_height'] = None

    # ------------------------------------------------------------------ send

    def get_view_key_pair(self) -> Tuple[str, str]:
        """(private view key hex, public spend key hex) -- enough to create a
        watch-only wallet that sees this wallet's history and balances."""
        return (self.keystore.view_key_hex, self.keystore.spend_pub_hex)

    def get_view_key_str(self) -> str:
        """navio-core compatible: 160 hex chars, view key (32 bytes)
        followed by the public spending key (48 bytes). Can be passed
        directly to navio-core's createwallet seed parameter."""
        vk, sp = self.get_view_key_pair()
        return f'{vk}{sp}'

    def _spending_keyring(self, password) -> BlsctKeyRing:
        if self.is_watching_only():
            raise UserFacingException(
                _('This is a watching-only wallet: it cannot spend or stake.'))
        keyring = self.keyring
        if self.keystore.has_password():
            self.keystore.check_password(password)
        if not keyring.can_spend():
            keyring = BlsctKeyRing(
                self.keystore.get_seed_hex(password),
                passphrase=self.keystore.get_passphrase(password) or None)
            keyring.subaddr_by_hashid = dict(self.keyring.subaddr_by_hashid)
        return keyring

    @staticmethod
    def _coin_to_spendable(c: 'BlsctUtxo') -> SpendableOutput:
        d = c.d
        return SpendableOutput(
            output_hash=c.output_hash,
            amount=d['amount'],
            gamma_hex=d['gamma'],
            blinding_key_hex=d['blinding_key'],
            account=d['account'],
            index=d['addr_index'],
            staked_commitment=bool(d.get('staked')),
            token_id_hex=d.get('token_id'),
        )

    def send_candidate_coins(self, domain_coins: Optional[Sequence[str]] = None,
                             min_privacy: Optional[float] = None) -> List[BlsctUtxo]:
        """Coins a plain send may use: the manual selection if given (the
        privacy floor does not apply to it), else every spendable coin at or
        above `min_privacy` bits (unknown scores excluded)."""
        coins = self.get_spendable_coins()
        if domain_coins:
            return [c for c in coins if c.output_hash in domain_coins]
        floor = blsct_privacy.bits_to_mbits(min_privacy)
        if floor is not None:
            coins = [c for c in coins
                     if c.privacy_mbits is not None and c.privacy_mbits >= floor]
        return coins

    def _plan_send(self, recipients: Sequence[Tuple[str, int, str]],
                   domain_coins: Optional[Sequence[str]] = None,
                   subtract_fee_from_amount: bool = False,
                   min_privacy: Optional[float] = None):
        """Coin selection for a plain send; keyring-independent.
        -> (utxos, recipients, est_fee)

        Without `domain_coins` the selection prefers not to mix privacy
        scores (blsct_privacy.select_by_privacy) and, with `min_privacy`
        (bits), only uses coins scored at least that. A manual selection
        (`domain_coins`) is used as given."""
        coins = self.get_spendable_coins()
        if domain_coins:
            coins = [c for c in coins if c.output_hash in domain_coins]
        coins.sort(key=lambda c: -c.d['amount'])
        total_out = sum(a for (_, a, _) in recipients)
        est_fee = lambda n: (n + len(recipients) + 2) * navio_blsct.DEFAULT_FEE_PER_COMPONENT

        def greedy(candidates):
            selected = []
            selected_amt = 0
            for c in candidates:
                if selected_amt >= total_out + (0 if subtract_fee_from_amount else est_fee(len(selected))):
                    break
                selected.append(c)
                selected_amt += c.d['amount']
            if selected_amt < total_out + (0 if subtract_fee_from_amount else est_fee(len(selected))):
                if not (subtract_fee_from_amount and selected_amt >= total_out):
                    return None
            return selected

        if domain_coins:
            selected = greedy(coins)
        else:
            selected = blsct_privacy.select_by_privacy(
                coins, greedy, lambda c: c.privacy_mbits,
                min_mbits=blsct_privacy.bits_to_mbits(min_privacy))
        if selected is None:
            if min_privacy is not None and not domain_coins and greedy(coins) is not None:
                raise blsct_privacy.NotEnoughPrivateFunds(min_privacy)
            raise NotEnoughFunds()
        utxos = [self._coin_to_spendable(c) for c in selected]
        recs = [r if isinstance(r, Recipient) else Recipient(r[0], r[1], r[2] or '')
                for r in recipients]
        return utxos, recs, est_fee(len(selected))

    def create_blsct_transaction(self, recipients: Sequence[Tuple[str, int, str]],
                                 password=None, fixed_fee: Optional[int] = None,
                                 domain_coins: Optional[Sequence[str]] = None,
                                 subtract_fee_from_amount: bool = False,
                                 aggregate: bool = True,
                                 min_privacy: Optional[float] = None):
        """recipients: [(nav1 address, amount_sats, memo)]
        Returns navio_blsct.BuiltTx.

        With `aggregate` (and no fixed fee) the send is merged with cover
        candidates when the background puller has any; the fee then also
        pays for the covers. The plain tx is kept and broadcast instead if
        the network rejects the aggregate.

        `min_privacy` (bits): only spend coins with at least that privacy
        score (see _plan_send); covers are not affected."""
        keyring = self._spending_keyring(password)
        utxos, recs, _fee = self._plan_send(
            recipients, domain_coins, subtract_fee_from_amount, min_privacy)
        plain = navio_blsct.build_signed_tx(
            keyring, utxos, recs,
            fixed_fee=fixed_fee,
            subtract_fee_from_amount=subtract_fee_from_amount,
            transcript_v2=self._wants_transcript_v2())
        if fixed_fee is not None or not aggregate or not self.config.BLSCT_AGGREGATE_SENDS:
            return plain
        built = self._build_aggregated(
            keyring, utxos, recs, plain=plain,
            subtract_fee_from_amount=subtract_fee_from_amount,
            transcript_v2=self._wants_transcript_v2())
        return built or plain

    # ------------------------------------------------------------ aggregation

    def _cover_aggregation_enabled(self) -> bool:
        if not self.config.BLSCT_AGGREGATE_SENDS or self.is_watching_only():
            return False
        # mainnet has seeds; elsewhere only with configured relays
        return constants.net.NET_NAME == 'mainnet' or bool(self.config.BLSCT_P2P_PEERS)

    def _serving_enabled(self) -> bool:
        if (not self.config.BLSCT_SERVE_CANDIDATES or self.is_watching_only()
                or not navio_blsct.supports_fee_free_signing()):
            return False
        return constants.net.NET_NAME == 'mainnet' or bool(self.config.BLSCT_P2P_PEERS)

    def _p2p_enabled(self) -> bool:
        return self._cover_aggregation_enabled() or self._serving_enabled()

    def make_served_candidate(self) -> Optional[bytes]:
        """A fee-0, 1-in/1-out self-spend of one of our coins for another
        wallet's aggregate, or None. Mirrors naviod's BuildAndSendCandidate:
        a random free NAV coin (each live candidate spends a distinct one,
        reserved for the requester's key lifetime), at most
        SERVE_MAX_COINS_PER_WINDOW coins per hour, only while the wallet can
        sign without asking for the password. The coin goes back to the
        sub-address it came from, with a random blinding key."""
        import secrets
        if not self.config.BLSCT_SERVE_CANDIDATES or not self._serving_enabled():
            return None
        password = None
        if self.has_keystore_encryption():
            password = self.get_unlocked_password()
            if password is None:
                return None
        now = time.time()
        with self._serve_lock:
            self._served_times = [t for t in self._served_times
                                  if t + blsct_p2pmsg.SERVE_WINDOW > now]
            if len(self._served_times) >= blsct_p2pmsg.SERVE_MAX_COINS_PER_WINDOW:
                return None
            self._served_inputs = {h: t for h, t in self._served_inputs.items() if t > now}
            coins = [c for c in self.get_spendable_coins()
                     if not c.d.get('token_id') and not c.d.get('staked')
                     and c.d.get('height', 0) > 0
                     and c.output_hash not in self._served_inputs
                     and c.d.get('account') in (MAIN_ACCOUNT, CHANGE_ACCOUNT)]
            if not coins:
                return None
            coin = secrets.choice(coins)
            # reserve before building, outside the lock nobody else can pick it
            self._served_inputs[coin.output_hash] = now + blsct_p2pmsg.PULL_KEY_TTL
            self._served_times.append(now)
        try:
            keyring = self._spending_keyring(password)
            u = self._coin_to_spendable(coin)
            built = navio_blsct.build_signed_tx(
                keyring, [u], [Recipient(keyring.address(u.account, u.index), u.amount, 'candidate')],
                fixed_fee=0, emit_fee_output=False,
                transcript_v2=self._wants_transcript_v2())
        except Exception as e:
            with self._serve_lock:
                self._served_inputs.pop(coin.output_hash, None)
                if now in self._served_times:
                    self._served_times.remove(now)
            self.logger.info(f'could not build a cover candidate: {e!r}')
            return None
        return bytes.fromhex(built.raw_hex)

    async def _p2p_open_connection(self, host, port):
        # looked up per connect, so a proxy change applies to new connections
        proxy = ESocksProxy.from_network_settings(self.network)
        if proxy:
            return await proxy.open_connection(host, port)
        return await asyncio.open_connection(host, port)

    async def _cover_puller_seeds(self) -> List[Tuple[str, int]]:
        peers = []
        for entry in self.config.BLSCT_P2P_PEERS or []:
            try:
                host, port = str(entry).rsplit(':', 1)
                peers.append((host.strip('[]'), int(port)))
            except ValueError:
                self.logger.info(f'ignoring bad blsct_p2p_peers entry {entry!r}')
        if constants.net.NET_NAME == 'mainnet':
            port = blsct_p2pmsg.MAINNET_PORT
            for seed in blsct_p2pmsg.MAINNET_SEEDS:
                if ESocksProxy.from_network_settings(self.network):
                    peers.append((seed, port))  # resolved by the proxy: no local DNS
                    continue
                try:
                    infos = await asyncio.get_running_loop().getaddrinfo(
                        seed, port, type=socket.SOCK_STREAM)
                except OSError as e:
                    self.logger.info(f'could not resolve {seed}: {e!r}')
                    continue
                for info in infos:
                    if (info[4][0], port) not in peers:
                        peers.append((info[4][0], port))
        return peers

    async def _run_cover_puller(self):
        known = []
        for entry in self.config.BLSCT_P2P_KNOWN_PEERS or []:
            try:
                known.append((str(entry[0]), int(entry[1])))
            except (TypeError, ValueError, IndexError):
                pass
        magic = (blsct_p2pmsg.MAINNET_MAGIC if constants.net.NET_NAME == 'mainnet'
                 else blsct_p2pmsg.TESTNET_MAGIC)

        def save_good(peers):
            self.config.BLSCT_P2P_KNOWN_PEERS = [[h, p] for h, p in peers]

        self.cover_puller = blsct_p2pmsg.CandidatePuller(
            peers=await self._cover_puller_seeds(), magic=magic, known_good=known,
            open_connection=self._p2p_open_connection, on_good_peers=save_good,
            is_input_spent=self._is_own_spent_input,
            pull=self._cover_aggregation_enabled(),
            candidate_provider=(self.make_served_candidate
                                if self._serving_enabled() else None))
        try:
            await self.cover_puller.run()
        finally:
            self.cover_puller = None

    def _is_own_spent_input(self, output_hash: str) -> bool:
        # we can only tell for our own outputs (e.g. after a restore from
        # another device that served covers); others fail at broadcast
        d = self.blsct_outputs.get(output_hash)
        return bool(d and d.get('spent_by'))

    @event_listener
    def on_event_proxy_set(self, *args):
        if self.cover_puller:
            self.cover_puller.disconnect_all()

    def _take_covers(self, utxos: Sequence[SpendableOutput]):
        puller = self.cover_puller
        if puller is None:
            return []
        n = min(-(-len(utxos) // blsct_p2pmsg.COVER_INPUT_RATIO),
                blsct_p2pmsg.POOL_MAX_COMBINED)
        own = {u.output_hash for u in utxos}
        return puller.take(n, exclude_inputs=own)

    def _build_aggregated(self, keyring, utxos, recs, *, plain, subtract_fee_from_amount,
                          transcript_v2) -> Optional[navio_blsct.BuiltTx]:
        """Our half sized and funded for the covers, merged with them. The
        plain tx is kept for a fallback broadcast. None if no covers."""
        covers = self._take_covers(utxos)
        if not covers:
            return None
        try:
            raws = [c.raw for c in covers]
            own = navio_blsct.build_signed_tx(
                keyring, utxos, recs,
                subtract_fee_from_amount=subtract_fee_from_amount,
                transcript_v2=transcript_v2,
                extra_size=navio_blsct.cover_extra_size(raws),
                cover_count=len(raws))
            agg_hex = navio_blsct.combine_with_covers(own.raw_hex, raws)
            if own.fee < navio_blsct._required_fee(len(agg_hex) // 2):
                raise ValueError('aggregate fee below the required minimum')
        except NotEnoughFunds:
            # the covers' share of the fee does not fit: send without them
            self.cover_puller and self.cover_puller.put_back(covers)
            return None
        except Exception as e:
            self.logger.warning(f'aggregation failed, sending plain: {e!r}')
            return None
        # stable reference from our half: the merged tx has foreign outputs
        # that our view key does not recover either
        ref = self.blsct_tx_reference(parse_tx_hex(own.raw_hex))
        agg = parse_tx_hex(agg_hex)
        while len(self._pending_aggregates) >= 16:   # built but never broadcast
            self._pending_aggregates.pop(next(iter(self._pending_aggregates)))
        self._pending_aggregates[agg.txid] = PendingAggregate(ref, covers, plain)
        self.logger.info(f'aggregated send with {len(covers)} cover(s): {agg.txid}')
        return navio_blsct.BuiltTx(agg_hex, agg.txid, own.fee)

    # ---------------------------------------------------------------- staking

    @staticmethod
    def _delegation_id(d: Optional[dict]) -> str:
        """Group identity of a stake: same delegate key and reward address
        (or '' for undelegated stakes). Mirrors DelegationRequest::GetId()."""
        if not d:
            return ''
        return d['delegate_key'] + ':' + d['reward_address']

    def _next_staking_address(self) -> str:
        used = set()
        with self._blsct_lock:
            for d in self.blsct_outputs.values():
                if d.get('account') == STAKING_ACCOUNT:
                    used.add(d.get('addr_index'))
        index = 0
        while index in used:
            index += 1
        self.keyring.ensure_keypool(STAKING_ACCOUNT, index + 1 + GAP_LIMIT)
        return self.keyring.address(STAKING_ACCOUNT, index)

    @staticmethod
    def _normalize_delegate_key(delegate_key_hex: str) -> str:
        """Drop what copy/paste tends to drag along (line breaks inside the
        key, zero-width characters from chat apps, a 0x prefix)."""
        s = ''.join(c for c in delegate_key_hex
                    if not c.isspace() and unicodedata.category(c) != 'Cf')
        if s[:2].lower() == '0x':
            s = s[2:]
        return s.lower()

    def _parse_delegate_key(self, delegate_key_hex: str) -> bytes:
        b = navio_blsct.get_blsct()
        key_hex = self._normalize_delegate_key(delegate_key_hex)
        try:
            key_bytes = bytes.fromhex(key_hex)
        except ValueError:
            raise UserFacingException(
                'delegate key must be hexadecimal (0-9, a-f)')
        if len(key_bytes) != stake_delegation.POINT_SIZE:
            raise UserFacingException(
                f'delegate key must be {2 * stake_delegation.POINT_SIZE} hex '
                f'characters (got {len(key_hex)})')
        try:
            valid = b.Point.deserialize(key_hex).is_valid()
        except Exception:
            valid = False
        if not valid:
            raise UserFacingException('delegate key is not a valid 48-byte G1 point')
        return key_bytes

    def create_stake_transaction(self, amount: int, password=None, *,
                                 delegate_key_hex: Optional[str] = None,
                                 reward_address: Optional[str] = None,
                                 consolidate: bool = True,
                                 fixed_fee: Optional[int] = None):
        """Lock `amount` sats for staking (a staked-commitment output to our
        own staking sub-address).

        With `delegate_key_hex`, block production is delegated to that
        staking operator (cold staking): the output carries the commitment
        opening encrypted to the operator, who can then stake it but never
        spend it. Block rewards are requested to be paid to `reward_address`
        (default: a fresh address of this wallet); note the reward routing is
        advisory - the operator controls its own coinbase.

        Existing confirmed stakes with the same delegation identity (same
        delegate key + reward address; or undelegated, for a plain stake) are
        consolidated into the new output. Returns navio_blsct.BuiltTx."""
        if amount <= 0:
            raise UserFacingException('amount must be positive')
        delegation = None
        if delegate_key_hex:
            if not navio_blsct.supports_data_predicate():
                raise UserFacingException(
                    'stake delegation is not supported by the installed '
                    'navio-blsct bindings; please upgrade')
            key_bytes = self._parse_delegate_key(delegate_key_hex)
            if not reward_address:
                reward_address = self.get_unused_address()
            try:
                navio_blsct.get_blsct().Address.decode(reward_address)
            except Exception:
                raise UserFacingException('invalid reward address')
            delegation = stake_delegation.DelegationRequest(key_bytes, reward_address)
        elif reward_address:
            raise UserFacingException('reward_address requires a delegate key')

        utxos, recs, _fee = self._plan_stake(
            amount, delegation=delegation, consolidate=consolidate)
        keyring = self._spending_keyring(password)
        return navio_blsct.build_signed_tx(keyring, utxos, recs,
                                           fixed_fee=fixed_fee,
                                           transcript_v2=self._wants_transcript_v2())

    def _plan_stake(self, amount: int, *, delegation, consolidate: bool = True):
        staked_inputs = []
        if consolidate:
            want_id = delegation.id() if delegation else ''
            staked_inputs = [
                u for u in self.get_staked_outputs()
                if u.d.get('height', 0) > 0
                and self._delegation_id(u.d.get('delegation')) == want_id
            ]
        consolidated = sum(u.d['amount'] for u in staked_inputs)
        total_staked = amount + consolidated
        if total_staked < MIN_STAKE_AMOUNT:
            raise UserFacingException(
                f'total stake must be at least {MIN_STAKE_AMOUNT} sats')

        coins = self.get_spendable_coins()
        coins.sort(key=lambda c: -c.d['amount'])
        est_fee = lambda n: (n + 3) * navio_blsct.DEFAULT_FEE_PER_COMPONENT
        selected = []
        selected_amt = 0
        for c in coins:
            if selected_amt >= amount + est_fee(len(selected) + len(staked_inputs)):
                break
            selected.append(c)
            selected_amt += c.d['amount']
        if selected_amt < amount + est_fee(len(selected) + len(staked_inputs)):
            raise NotEnoughFunds()

        utxos = [self._coin_to_spendable(c) for c in selected + staked_inputs]
        stake_addr = self._next_staking_address()
        rec = Recipient(stake_addr, total_staked, '', 'StakedCommitment',
                        MIN_STAKE_AMOUNT, delegation)
        return utxos, [rec], est_fee(len(selected) + len(staked_inputs))

    def _parse_stake_delegation(self, delegate_key_hex, reward_address):
        """Shared validation for stake/delegate params; -> DelegationRequest|None"""
        if not delegate_key_hex:
            if reward_address:
                raise UserFacingException('reward_address requires a delegate key')
            return None
        if not navio_blsct.supports_data_predicate():
            raise UserFacingException(
                'stake delegation is not supported by the installed '
                'navio-blsct bindings; please upgrade')
        key_bytes = self._parse_delegate_key(delegate_key_hex)
        if not reward_address:
            reward_address = self.get_unused_address()
        try:
            navio_blsct.get_blsct().Address.decode(reward_address)
        except Exception:
            raise UserFacingException('invalid reward address')
        return stake_delegation.DelegationRequest(key_bytes, reward_address)

    def create_unstake_transaction(self, amount: Optional[int] = None,
                                   password=None, *,
                                   delegate_key_hex: Optional[str] = None,
                                   fixed_fee: Optional[int] = None):
        """Unlock staked funds. Operates on one delegation group at a time:
        by default the undelegated stakes; pass `delegate_key_hex` to unstake
        coins delegated to that operator. `amount=None` unstakes the whole
        group. The unstaked amount (minus the fee) becomes a normal spendable
        output; any remainder stays staked with the same delegation. Returns
        navio_blsct.BuiltTx."""
        group = [u for u in self.get_staked_outputs() if u.d.get('height', 0) > 0]
        if delegate_key_hex:
            key = self._normalize_delegate_key(delegate_key_hex)
            group = [u for u in group
                     if (u.d.get('delegation') or {}).get('delegate_key') == key]
        else:
            group = [u for u in group if not u.d.get('delegation')]
        if not group:
            raise UserFacingException('no matching staked outputs')
        total_group = sum(u.d['amount'] for u in group)
        if amount is None:
            amount = total_group
        if amount <= 0 or amount > total_group:
            raise UserFacingException(
                f'invalid unstake amount (staked in this group: {total_group} sats)')

        group.sort(key=lambda u: -u.d['amount'])
        selected = []
        selected_amt = 0
        for u in group:
            if selected_amt >= amount:
                break
            selected.append(u)
            selected_amt += u.d['amount']
        remainder = selected_amt - amount

        recipients = []
        if remainder > 0:
            if remainder < MIN_STAKE_AMOUNT:
                raise UserFacingException(
                    f'the remaining stake would fall below the minimum '
                    f'({MIN_STAKE_AMOUNT} sats); unstake less or everything')
            deleg = selected[0].d.get('delegation')
            delegation = None
            if deleg:
                if not navio_blsct.supports_data_predicate():
                    raise UserFacingException(
                        'stake delegation is not supported by the installed '
                        'navio-blsct bindings; please upgrade')
                delegation = stake_delegation.DelegationRequest(
                    bytes.fromhex(deleg['delegate_key']), deleg['reward_address'])
            stake_addr = self._next_staking_address()
            recipients.append(Recipient(stake_addr, remainder, '',
                                        'StakedCommitment', MIN_STAKE_AMOUNT,
                                        delegation))

        keyring = self._spending_keyring(password)
        utxos = [self._coin_to_spendable(u) for u in selected]
        return navio_blsct.build_signed_tx(keyring, utxos, recipients,
                                           fixed_fee=fixed_fee,
                                           transcript_v2=self._wants_transcript_v2())

    def _plan_unstake(self, amount: Optional[int] = None, *,
                      delegate_key_hex: Optional[str] = None):
        """Same selection logic as create_unstake_transaction, without the
        keyring. -> (utxos, recipients, est_fee)"""
        group = [u for u in self.get_staked_outputs() if u.d.get('height', 0) > 0]
        if delegate_key_hex:
            key = self._normalize_delegate_key(delegate_key_hex)
            group = [u for u in group
                     if (u.d.get('delegation') or {}).get('delegate_key') == key]
        else:
            group = [u for u in group if not u.d.get('delegation')]
        if not group:
            raise UserFacingException('no matching staked outputs')
        total_group = sum(u.d['amount'] for u in group)
        if amount is None:
            amount = total_group
        if amount <= 0 or amount > total_group:
            raise UserFacingException(
                f'invalid unstake amount (staked in this group: {total_group} sats)')
        group.sort(key=lambda u: -u.d['amount'])
        selected = []
        selected_amt = 0
        for u in group:
            if selected_amt >= amount:
                break
            selected.append(u)
            selected_amt += u.d['amount']
        remainder = selected_amt - amount
        recipients = []
        if remainder > 0:
            if remainder < MIN_STAKE_AMOUNT:
                raise UserFacingException(
                    f'the remaining stake would fall below the minimum '
                    f'({MIN_STAKE_AMOUNT} sats); unstake less or everything')
            deleg = selected[0].d.get('delegation')
            delegation = None
            if deleg:
                if not navio_blsct.supports_data_predicate():
                    raise UserFacingException(
                        'stake delegation is not supported by the installed '
                        'navio-blsct bindings; please upgrade')
                delegation = stake_delegation.DelegationRequest(
                    bytes.fromhex(deleg['delegate_key']), deleg['reward_address'])
            stake_addr = self._next_staking_address()
            recipients.append(Recipient(stake_addr, remainder, '',
                                        'StakedCommitment', MIN_STAKE_AMOUNT,
                                        delegation))
        utxos = [self._coin_to_spendable(u) for u in selected]
        est_fee = (len(utxos) + len(recipients) + 3) * navio_blsct.DEFAULT_FEE_PER_COMPONENT
        return utxos, recipients, est_fee

    # ------------------------------------------------------------- air-gap

    def _airgap_env(self) -> dict:
        from . import constants
        return {
            'genesis_hex': constants.net.GENESIS,
            'fingerprint_hex': self.get_fingerprint(),
        }

    def _proposal_from_plan(self, plan) -> dict:
        from . import airgap
        utxos, recipients, fee = plan
        return airgap.make_proposal_payload(
            **self._airgap_env(), utxos=utxos, recipients=recipients, fee=fee,
            transcript_v2=self._wants_transcript_v2())

    def make_send_proposal(self, recipients, *, domain_coins=None,
                           subtract_fee_from_amount: bool = False,
                           min_privacy: Optional[float] = None) -> dict:
        from . import airgap
        utxos, recs, fee = self._plan_send(
            recipients, domain_coins, subtract_fee_from_amount, min_privacy)
        return airgap.make_proposal_payload(
            **self._airgap_env(), utxos=utxos, recipients=recs, fee=fee,
            subtract_fee_from_amount=subtract_fee_from_amount,
            transcript_v2=self._wants_transcript_v2())

    def make_stake_proposal(self, amount: int, *,
                            delegate_key_hex: Optional[str] = None,
                            reward_address: Optional[str] = None,
                            consolidate: bool = True) -> dict:
        if amount <= 0:
            raise UserFacingException('amount must be positive')
        delegation = self._parse_stake_delegation(delegate_key_hex, reward_address)
        return self._proposal_from_plan(
            self._plan_stake(amount, delegation=delegation, consolidate=consolidate))

    def make_unstake_proposal(self, amount: Optional[int] = None, *,
                              delegate_key_hex: Optional[str] = None) -> dict:
        return self._proposal_from_plan(
            self._plan_unstake(amount, delegate_key_hex=delegate_key_hex))

    def make_token_send_proposal(self, token_id_hex: str, recipients) -> dict:
        return self._proposal_from_plan(
            self._plan_token_send(token_id_hex, recipients))

    def check_airgap_proposal(self, payload: dict) -> dict:
        """Offline-signer side: validate the envelope and structure and
        return a display summary. Raises UserFacingException on mismatch."""
        from . import airgap
        airgap.check_envelope(payload, expected_type='prop', **self._airgap_env())
        utxos, recipients, fee, subtract = airgap.proposal_to_plan(payload)
        # classify each proposed output: does it pay this wallet?
        own = set(self.get_addresses())
        outputs = []
        for r in recipients:
            outputs.append({
                'address': r.address,
                'amount': r.amount,
                'memo': r.memo,
                'type': r.output_type,
                'is_mine': r.address in own,
                'token_id': r.token_id_hex or '',
                'delegate_key': (r.delegation.delegate_key.hex()
                                 if r.delegation else ''),
                'reward_address': (r.delegation.reward_address
                                   if r.delegation else ''),
            })
        return {
            'outputs': outputs,
            'fee': fee,
            'subtract_fee_from_amount': subtract,
            'total_in': sum(u.amount for u in utxos),
            'num_inputs': len(utxos),
            'age_seconds': airgap.proposal_age_seconds(payload),
        }

    def sign_airgap_proposal(self, payload: dict, password=None) -> dict:
        """Offline-signer side: build and sign the transaction described by a
        (checked) proposal; change is derived by this wallet's own builder.
        Returns the reply payload."""
        from . import airgap
        airgap.check_envelope(payload, expected_type='prop', **self._airgap_env())
        utxos, recipients, fee, subtract = airgap.proposal_to_plan(payload)
        # make sure the keypool covers every referenced index
        for u in utxos:
            self.keyring.ensure_keypool(u.account, u.index + 1)
        keyring = self._spending_keyring(password)
        built = navio_blsct.build_signed_tx(
            keyring, utxos, recipients, fixed_fee=fee,
            subtract_fee_from_amount=subtract,
            transcript_v2=airgap.proposal_wants_transcript_v2(payload))
        return airgap.make_reply_payload(
            **self._airgap_env(), txid_hex=built.txid, raw_hex=built.raw_hex)

    def check_airgap_reply(self, payload: dict) -> Tuple[str, str]:
        """Online side: validate a signed reply; -> (txid_hex, raw_hex)."""
        from . import airgap
        airgap.check_envelope(payload, expected_type='signed', **self._airgap_env())
        raw = payload.get('raw')
        txid = payload.get('txid')
        if not (isinstance(raw, bytes) and raw and isinstance(txid, bytes)
                and len(txid) == 32):
            raise UserFacingException(_('Malformed signed transaction payload'))
        parsed = navio_blsct.parse_tx_hex(raw.hex())
        if parsed.txid != txid.hex():
            raise UserFacingException(_('Signed transaction id mismatch'))
        return txid.hex(), raw.hex()

    async def broadcast_blsct_transaction(self, raw_hex: str) -> str:
        if not self.network or not self.network.interface:
            raise UserFacingException('not connected')
        pending = self._pending_aggregates.pop(parse_tx_hex(raw_hex).txid, None)
        try:
            txid = await self.network.interface.session.send_request(
                'blockchain.transaction.broadcast', [raw_hex], timeout=30)
        except RPCError as e:
            # an explicit rejection (a timeout may still have gone through):
            # most likely a cover's input is spent. Send our half alone.
            if pending is None:
                raise
            self.logger.info(f'aggregate rejected ({e!r}); broadcasting plain tx')
            raw_hex = pending.fallback.raw_hex
            pending = None
            txid = await self.network.interface.session.send_request(
                'blockchain.transaction.broadcast', [raw_hex], timeout=30)
        ref = self.process_own_transaction(raw_hex, txid,
                                           ref=pending.ref if pending else None)
        self.save_db()
        util.trigger_callback('wallet_updated', self)
        # return the stable output-hash reference (txids mutate on
        # aggregation); callers display this to the user
        return ref or txid

    def blsct_tx_reference(self, parsed) -> Optional[str]:
        """Stable user-facing reference for a tx we built: the hash of the
        destination output (first output not recovered by our view key),
        falling back to the first output. Same convention as navio-core,
        which references transactions by output hash because BLSCT txids
        mutate when transactions are aggregated into a block."""
        fallback = None
        for out in parsed.outputs:
            if not out.has_blsct:
                continue
            if fallback is None:
                fallback = out.output_hash
            pair = self.keyring.match_output(
                out.blinding_key.hex(), out.spending_key.hex(), out.view_tag)
            if not pair:
                return out.output_hash
        return fallback

    def process_own_transaction(self, raw_hex: str, txid: str,
                                ref: Optional[str] = None) -> Optional[str]:
        """Mark inputs spent and pick up our own (change) outputs from a tx
        we just broadcast. Returns the stable output-hash reference."""
        parsed = parse_tx_hex(raw_hex)
        if ref is None:
            ref = self.blsct_tx_reference(parsed)
        # every input of the broadcast tx, covers' included; the block view
        # (BlsctSynchronizer) replaces this if a staker merges the tx further
        ctx = self.privacy_context([tin.prevout_hash for tin in parsed.inputs],
                                   [o.output_hash for o in parsed.outputs])
        for tin in parsed.inputs:
            self._mark_spent(tin.prevout_hash, txid, 0, ref=ref)
        for out in parsed.outputs:
            if not out.has_blsct:
                continue
            pair = self.keyring.match_output(
                out.blinding_key.hex(), out.spending_key.hex(), out.view_tag)
            if not pair:
                continue
            rec = self.keyring.try_recover_output(out)
            if not rec:
                continue
            token_id = out.token_id.hex() if (out.token_id and out.token_id != bytes(32)) else None
            staked, delegation = self._classify_output(out)
            score = ctx.score_output()
            self._store_output(out.output_hash,
                               tx_hash=txid, height=0, amount=rec.amount,
                               gamma_hex=rec.gamma_hex,
                               blinding_key_hex=out.blinding_key.hex(),
                               account=pair[0], addr_index=pair[1],
                               memo=rec.memo, token_id=token_id,
                               staked=staked, delegation=delegation,
                               privacy_mbits=score)
        return ref


class PendingAggregate(NamedTuple):
    ref: Optional[str]                       # reference computed from our half
    covers: list                             # blsct_p2pmsg.Candidate
    fallback: navio_blsct.BuiltTx            # our half alone, plain fee


class BlsctSynchronizer(NetworkJobOnDefaultServer):
    """Linear block scanner: downloads BLSCT key material for every block
    and trial-matches outputs against the wallet's view key."""

    def __init__(self, wallet: Blsct_Wallet, network: 'Network'):
        self.wallet = wallet
        # the session found not to support get_outputs, if any
        self._batch_outputs_unsupported = None
        NetworkJobOnDefaultServer.__init__(self, network)

    async def _run_tasks(self, *, taskgroup):
        await super()._run_tasks(taskgroup=taskgroup)
        async with taskgroup as group:
            await group.spawn(self.main())

    def diagnostic_name(self):
        return f'{self.wallet.diagnostic_name()}-blsct-sync'

    def _last_synced(self) -> int:
        return self.wallet.blsct_sync.get('last_height', -1)

    def _set_last_synced(self, height: int):
        self.wallet.blsct_sync['last_height'] = height

    def _stored_hash(self, height: int) -> Optional[str]:
        return self.wallet.blsct_sync.get('hashes', {}).get(str(height))

    def _store_hash(self, height: int, h: str):
        hashes = self.wallet.blsct_sync.get('hashes')
        if hashes is None:
            self.wallet.blsct_sync['hashes'] = {}
            hashes = self.wallet.blsct_sync['hashes']
        hashes[str(height)] = h
        old = height - BLOCK_HASH_RETENTION
        if old >= 0 and str(old) in hashes:
            hashes.pop(str(old))

    def _local_hash(self, height: int) -> Optional[str]:
        blockchain = self.network.blockchain()
        try:
            return blockchain.get_hash(height)
        except Exception:
            return None

    async def _check_reorg(self):
        last = self._last_synced()
        local_height = self.network.get_local_height()
        if local_height > 0 and last > local_height:
            self.logger.info(f'scan pointer {last} above local tip {local_height}; rewinding')
            self.wallet._unspend_above(local_height)
            last = local_height
            self._set_last_synced(last)
        while last >= 0:
            stored = self._stored_hash(last)
            if stored is None:
                break
            local = self._local_hash(last)
            if local is None:
                break
            if stored == local:
                break
            self.logger.info(f'reorg detected at height {last}')
            self.wallet._unspend_above(last - 1)
            hashes = self.wallet.blsct_sync.get('hashes', {})
            hashes.pop(str(last), None)
            last -= 1
            self._set_last_synced(last)

    def _header_ts(self, height: int) -> Optional[int]:
        header = self.network.blockchain().read_header(height)
        return header['timestamp'] if header else None

    def _resolve_creation_height(self, tip: int) -> None:
        """Replace a creation height estimated from a date (or a seed
        birthday) with the one found from header times. The estimate
        assumed exact BLOCK_INTERVAL blocks and ran days ahead of the
        chain, so restores skipped coins received shortly after the given
        date. Wallets restored by older versions only kept the estimate:
        their creation time is rebuilt from it. Lowers the start and
        rescans once; never raises it."""
        sync = self.wallet.blsct_sync
        if sync.get('creation_resolved'):
            return
        height = sync.get('creation_height', 0)
        ts = sync.get('creation_ts')
        if ts is None:
            ts = legacy_creation_ts(height)
        if height <= 0 or ts is None:
            sync['creation_resolved'] = True
            return
        found = height_for_timestamp(self._header_ts, ts - CREATION_TS_MARGIN, tip)
        if found is None:
            return  # headers not there yet; try again next round
        sync['creation_resolved'] = True
        if found < height:
            self.logger.info(f'creation height {height} is past the chain at the '
                             f'creation time; scanning from {found}')
            sync['creation_height'] = found
            sync['rescan_requested'] = True

    async def main(self):
        wallet = self.wallet
        start = wallet.blsct_sync.get('creation_height', 0)
        if self._last_synced() < start - 1:
            self._set_last_synced(start - 1)
        while True:
            try:
                await self._sync_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                self.logger.exception('blsct sync iteration failed')
                await asyncio.sleep(5)
            await asyncio.sleep(2)

    async def _sync_once(self):
        wallet = self.wallet
        server_height = self.network.get_server_height()
        local_height = self.network.get_local_height()
        tip = min(server_height, local_height) if server_height else local_height
        if tip <= 0:
            return
        self._resolve_creation_height(tip)
        if wallet.blsct_sync.pop('rescan_requested', None):
            start = wallet.blsct_sync.get('creation_height', 0)
            self.logger.info(f'rescan requested: rewinding to {start}')
            self._set_last_synced(start - 1)
            wallet.blsct_sync['hashes'] = {}
        await self._check_reorg()
        progressed = False

        def request_range(start):
            return asyncio.ensure_future(self.session.send_request(
                'blockchain.block.get_range_txs_keys', [start], timeout=120))

        # the next range is requested before the current one is processed,
        # so the download overlaps with matching and output fetching
        next_res = None
        try:
            while self._last_synced() < tip:
                start = self._last_synced() + 1
                res = await (next_res or request_range(start))
                next_res = None
                blocks = res.get('blocks') or []
                next_height = res.get('next_height', start + len(blocks))
                if not blocks and next_height <= start:
                    break
                if next_height <= tip:
                    next_res = request_range(next_height)
                await self._process_range(start, blocks, next_height)
                progressed = True
        finally:
            if next_res is not None:
                next_res.cancel()
        if progressed:
            wallet.save_db()
            util.trigger_callback('wallet_updated', wallet)
        if not wallet.is_up_to_date() and self._last_synced() >= tip > 0:
            wallet.set_blsct_up_to_date(True)

    async def _process_range(self, start: int, blocks: list, next_height: int):
        """Process one get_range_txs_keys page covering [start, next_height)."""
        wallet = self.wallet
        matches = await run_in_thread(self._match_batch, blocks)
        prefetched = await self._prefetch_outputs(
            [h for h in matches if h not in wallet.blsct_outputs])
        for i, block_txs in enumerate(blocks):
            height = start + i
            await self._process_block(height, block_txs or [],
                                      matches=matches, prefetched=prefetched)
            self._store_hash(height, self._local_hash(height) or '')
            self._set_last_synced(height)
        if next_height > start + len(blocks):
            self._set_last_synced(next_height - 1)
        # persist and show each page: catching up on a busy (staking)
        # wallet can take a while, and should neither look stuck nor
        # start over when the wallet is closed half way
        wallet.save_db()
        util.trigger_callback('wallet_updated', wallet)
        util.trigger_callback('status')

    @staticmethod
    def _tx_entries(block_txs: list):
        """-> (tx_hash, vouts, vins) for each well-formed entry of a block"""
        for entry in block_txs or []:
            try:
                tx_hash, keys = entry[0], entry[1]
            except (IndexError, TypeError):
                continue
            if not isinstance(keys, dict):
                continue
            vouts = keys.get('vout') or keys.get('outputs') or []
            vins = keys.get('vin') or keys.get('inputs') or []
            yield tx_hash, vouts, vins

    @staticmethod
    def _vout_hash(v) -> Optional[str]:
        return (v.get('outputHash') or v.get('output_hash')) if isinstance(v, dict) else None

    @staticmethod
    def _vin_prevout(v) -> Optional[str]:
        """Output hash a vin entry spends. electrumx writes
        {'prevoutHash': <output hash>} for every non-coinbase input, ours
        and foreign alike."""
        if not isinstance(v, dict):
            return None
        return (v.get('prevoutHash') or v.get('prevout_hash')
                or v.get('outputHash') or v.get('output_hash'))

    @staticmethod
    def _output_keys(v: dict):
        """-> (output_hash, blinding_key, spending_key, view_tag), or None"""
        bk = v.get('blindingKey') or v.get('blinding_key') or ''
        sk = v.get('spendingKey') or v.get('spending_key') or ''
        vt = v.get('viewTag') if v.get('viewTag') is not None else v.get('view_tag')
        ohash = v.get('outputHash') or v.get('output_hash')
        if not (bk and sk and ohash) or vt is None:
            return None
        return ohash, bk, sk, int(vt)

    def _match_batch(self, blocks: list) -> Dict[str, Tuple[int, int]]:
        """Trial-match every output of a batch of blocks against our keys
        (CPU only; run in a thread). -> {output_hash: (account, index)}"""
        keyring = self.wallet.keyring
        matches = {}
        for block_txs in blocks:
            for _tx_hash, vouts, _vins in self._tx_entries(block_txs):
                for v in vouts:
                    k = self._output_keys(v)
                    if k is None:
                        continue
                    pair = keyring.match_output(k[1], k[2], k[3])
                    if pair:
                        matches[k[0]] = pair
        return matches

    async def _prefetch_outputs(self, output_hashes: Sequence[str]) -> Dict[str, str]:
        """Download the given outputs (one sequential round trip each would
        make a staking wallet's catch-up take hours).
        -> {output_hash: output_hex}; failed downloads are left out."""
        session = self.session
        if output_hashes and self._batch_outputs_unsupported is not session:
            try:
                return await self._fetch_outputs_batched(output_hashes)
            except RPCError as e:
                if e.code != JSONRPC.METHOD_NOT_FOUND:
                    raise
                self.logger.info('server has no blockchain.transaction.get_outputs; '
                                 'falling back to single requests')
                self._batch_outputs_unsupported = session
        sem = asyncio.Semaphore(OUTPUT_FETCH_CONCURRENCY)
        result = {}

        async def fetch(h):
            async with sem:
                try:
                    result[h] = await session.send_request(
                        'blockchain.transaction.get_output', [h], timeout=30)
                except Exception as e:
                    self.logger.info(f'get_output({h}) failed: {e!r}')

        await asyncio.gather(*(fetch(h) for h in output_hashes))
        return result

    async def _fetch_outputs_batched(self, output_hashes: Sequence[str]) -> Dict[str, str]:
        """blockchain.transaction.get_outputs: up to OUTPUTS_BATCH_SIZE
        outputs per request, a few requests in flight. The server may return
        fewer items than asked for (response size cap); the rest is asked
        again. Outputs the server does not have are left out."""
        session = self.session
        result = {}
        queue = list(output_hashes)
        sem = asyncio.Semaphore(OUTPUTS_BATCH_CONCURRENCY)

        async def fetch(chunk):
            async with sem:
                items = await session.send_request(
                    'blockchain.transaction.get_outputs', [chunk], timeout=60)
            if not isinstance(items, list) or not items or len(items) > len(chunk):
                raise Exception(f'unexpected get_outputs response for {len(chunk)} hashes')
            for h, out_hex in zip(chunk, items):
                if out_hex is None:
                    self.logger.info(f'get_outputs: server does not have {h}')
                else:
                    result[h] = out_hex
            return chunk[len(items):]

        while queue:
            chunks = [queue[i:i + OUTPUTS_BATCH_SIZE]
                      for i in range(0, len(queue), OUTPUTS_BATCH_SIZE)]
            leftovers = await asyncio.gather(*(fetch(c) for c in chunks))
            queue = [h for rest in leftovers for h in rest]
        return result

    async def _process_block(self, height: int, block_txs: list, *,
                             matches: Optional[Dict[str, Tuple[int, int]]] = None,
                             prefetched: Optional[Dict[str, str]] = None):
        wallet = self.wallet
        keyring = wallet.keyring

        for tx_hash, vouts, vins in self._tx_entries(block_txs):
            is_coinbase = not vins
            prevouts = [p for p in (self._vin_prevout(v) for v in vins) if p]
            ctx = None   # built once, for the first output of ours

            for v in vouts:
                k = self._output_keys(v)
                if k is None:
                    continue
                ohash, bk, sk, vt = k
                if matches is not None:
                    pair = matches.get(ohash)
                else:
                    pair = await run_in_thread(keyring.match_output, bk, sk, vt)
                if not pair:
                    continue
                if ctx is None:
                    ctx = wallet.privacy_context(
                        prevouts, [h for h in (self._vout_hash(x) for x in vouts) if h])
                await self._fetch_and_store_output(
                    tx_hash, height, ohash, bk, pair, coinbase=is_coinbase,
                    out_hex=(prefetched or {}).get(ohash),
                    privacy=ctx)

            vout_hashes = [h for h in (self._vout_hash(v) for v in vouts) if h]
            for prevout in prevouts:
                if prevout in wallet.blsct_outputs:
                    wallet._mark_spent(prevout, tx_hash, height,
                                       ref=vout_hashes[0] if vout_hashes else None)

    async def _fetch_and_store_output(self, tx_hash: str, height: int,
                                      output_hash: str, blinding_key_hex: str,
                                      pair: Tuple[int, int], *,
                                      coinbase: bool = False,
                                      out_hex: Optional[str] = None,
                                      privacy: Optional[blsct_privacy.TxPrivacy] = None):
        """`privacy`: the containing tx's privacy context; the output's score
        is (re)computed from it, the block view replacing the mempool one."""
        wallet = self.wallet
        keyring = wallet.keyring
        existing = wallet.blsct_outputs.get(output_hash)
        if existing is not None:
            with wallet._blsct_lock:
                existing['tx_hash'] = tx_hash
                existing['height'] = height
                if coinbase:
                    existing['coinbase'] = True
                wallet._set_privacy_score(existing, wallet._score_stored_output(privacy, existing))
            return
        if out_hex is None:
            try:
                out_hex = await self.session.send_request(
                    'blockchain.transaction.get_output', [output_hash], timeout=30)
            except Exception as e:
                self.logger.info(f'get_output({output_hash}) failed: {e!r}')
                return
        try:
            parsed = parse_output_hex(out_hex)
        except Exception:
            self.logger.exception(f'could not parse output {output_hash}')
            return
        rec = await run_in_thread(keyring.try_recover_output, parsed)
        if rec is None:
            self.logger.info(f'output {output_hash} matched but did not recover')
            return
        # full TokenId serialization (token 32B + subid 8B le, signed subid:
        # fungible outputs carry -1), matching TokenId.serialize()
        token_id = None
        if parsed.token_id and parsed.token_id != bytes(32):
            token_id = (parsed.token_id.hex()
                        + parsed.token_nft_id.to_bytes(8, 'little', signed=True).hex())
        staked, delegation = wallet._classify_output(parsed)
        privacy_mbits = wallet._score_stored_output(privacy, {
            'account': pair[0], 'memo': rec.memo, 'amount': rec.amount, 'token_id': token_id,
            'address': keyring.address(pair[0], pair[1])})
        wallet._store_output(output_hash,
                             tx_hash=tx_hash, height=height, amount=rec.amount,
                             gamma_hex=rec.gamma_hex,
                             blinding_key_hex=blinding_key_hex,
                             account=pair[0], addr_index=pair[1],
                             memo=rec.memo, token_id=token_id,
                             staked=staked, delegation=delegation,
                             coinbase=coinbase, privacy_mbits=privacy_mbits)
        self.logger.info(f'found output {output_hash[:16]} amount={rec.amount} '
                         f'height={height} acct={pair} staked={staked}')
        local_height = wallet.network.get_local_height() if wallet.network else 0
        near_tip = height == 0 or height >= local_height - 2
        d = wallet.blsct_outputs.get(output_hash) or {}
        wallet._on_incoming_output(
            address=d.get('address', ''), amount=rec.amount, account=pair[0],
            staked=staked, token_id=token_id, near_tip=near_tip)


# ---------------------------------------------------------------------------
# wallet creation / restore
# ---------------------------------------------------------------------------

def create_new_blsct_wallet(*, path, config, password=None, encrypt_file=True,
                            creation_height: Optional[int] = None,
                            passphrase: str = '') -> dict:
    import os
    return _create_blsct_wallet(os.urandom(32).hex(), path=path, config=config,
                                password=password, encrypt_file=encrypt_file,
                                creation_height=creation_height or 0,
                                passphrase=passphrase)


# scanning starts this long before a wallet's creation time (clock skew,
# a creation date given as a day)
CREATION_TS_MARGIN = 24 * 3600


def height_for_timestamp(header_ts, target_ts: int, tip: int) -> Optional[int]:
    """Lowest height in [0, tip] whose header time is >= target_ts, by
    binary search over real header timestamps (header_ts(height) -> int or
    None). None if a header is missing."""
    lo, hi = 0, tip
    while lo < hi:
        mid = (lo + hi) // 2
        t = header_ts(mid)
        if t is None:
            return None
        if t < target_ts:
            lo = mid + 1
        else:
            hi = mid
    return lo


def legacy_creation_ts(creation_height: int) -> Optional[int]:
    """The time an older version turned into `creation_height` with
    estimate_height_for_timestamp (inverse of it, margin included)."""
    from . import constants
    genesis_ts = constants.net.GENESIS_TIMESTAMP
    if not genesis_ts or creation_height <= 0:
        return None
    return genesis_ts + creation_height * constants.net.BLOCK_INTERVAL + CREATION_TS_MARGIN


def timestamp_for_date(date_str: str) -> Optional[int]:
    import datetime
    try:
        d = datetime.datetime.strptime(date_str.strip(), '%Y-%m-%d')
    except Exception:
        return None
    return int(d.replace(tzinfo=datetime.timezone.utc).timestamp())


def set_creation_point(sync, creation_height: int,
                       creation_ts: Optional[int] = None) -> None:
    """Record where scanning starts. A height estimated from a time keeps
    that time, for the synchronizer to correct from header times; any other
    height (0, an exact height, a new wallet's tip) is final."""
    sync['creation_height'] = creation_height
    if creation_ts:
        sync['creation_ts'] = int(creation_ts)
    else:
        sync['creation_resolved'] = True


def estimate_height_for_timestamp(ts: int, margin: int = CREATION_TS_MARGIN) -> int:
    """Chain height at a unix timestamp minus a safety margin; 0 if
    pre-genesis or the network has no genesis timestamp configured.

    Only a first guess: blocks come slower than BLOCK_INTERVAL, so this
    lands past the real height (by ~7% of the chain's age). The
    synchronizer replaces it with the height found from header times,
    see BlsctSynchronizer._resolve_creation_height."""
    from . import constants
    genesis_ts = constants.net.GENESIS_TIMESTAMP
    if not genesis_ts or ts <= genesis_ts:
        return 0
    return max(0, int((ts - genesis_ts - margin) // constants.net.BLOCK_INTERVAL))


def estimate_height_for_date(date_str: str) -> int:
    """Estimate the chain height at a 'YYYY-MM-DD' date, with a one-day
    safety margin, for use as a scan starting point. Returns 0 on any
    parse problem or pre-genesis date."""
    ts = timestamp_for_date(date_str)
    if ts is None:
        return 0
    return estimate_height_for_timestamp(ts)


def split_blsct_view_key_str(text: str):
    """Accepts both view key formats and returns (view_key_hex, spend_pub_hex):
    - navio-core / canonical: 160 hex chars, view key (32B) + spend pubkey (48B)
    - legacy colon-separated: '<view_key_hex(64)>:<spend_pub_hex(96)>'
    Returns None if the text is not a view key string."""
    text = text.strip()
    if ':' in text:
        parts = text.split(':')
        if len(parts) != 2:
            return None
        vk, sp = parts
    elif len(text) == 160:
        vk, sp = text[:64], text[64:]
    else:
        return None
    if len(vk) != 64 or len(sp) != 96:
        return None
    if not all(c in '0123456789abcdefABCDEF' for c in vk + sp):
        return None
    return vk.lower(), sp.lower()


def is_blsct_view_key_str(text: str) -> bool:
    parts = split_blsct_view_key_str(text)
    if parts is None:
        return False
    try:
        BlsctKeyRing.from_view_key(*parts)
        return True
    except Exception:
        return False


def restore_blsct_wallet_from_text(text: str, *, path, config, password=None,
                                   encrypt_file=True,
                                   creation_height: int = 0,
                                   passphrase: str = '') -> dict:
    text = ' '.join(text.split())
    if is_blsct_view_key_str(text):
        vk, sp = split_blsct_view_key_str(text)
        return _create_blsct_watch_wallet(vk, sp, path=path, config=config,
                                          password=password,
                                          encrypt_file=encrypt_file,
                                          creation_height=creation_height)
    if len(text) == 64 and all(ch in '0123456789abcdefABCDEF' for ch in text):
        seed_hex = text.lower()
    else:
        from .navio_blsct import parse_birthday_mnemonic
        _base, entropy, birthday = parse_birthday_mnemonic(text)
        seed_hex = entropy.hex()
        creation_ts = None
        if birthday and not creation_height:
            creation_height = estimate_height_for_timestamp(birthday)
            creation_ts = birthday
        return _create_blsct_wallet(seed_hex, path=path, config=config,
                                    password=password, encrypt_file=encrypt_file,
                                    creation_height=creation_height,
                                    creation_ts=creation_ts,
                                    passphrase=passphrase, mnemonic_text=text)
    return _create_blsct_wallet(seed_hex, path=path, config=config,
                                password=password, encrypt_file=encrypt_file,
                                creation_height=creation_height,
                                passphrase=passphrase)


def _create_blsct_watch_wallet(view_key_hex, spend_pub_hex, *, path, config,
                               password, encrypt_file, creation_height,
                               creation_ts: Optional[int] = None) -> dict:
    from .storage import WalletStorage, StorageEncryptionVersion
    from .wallet_db import WalletDB
    from .wallet import Wallet
    storage = WalletStorage(path, allow_partial_writes=config.WALLET_PARTIAL_WRITES)
    if storage.file_exists():
        raise UserFacingException("Remove the existing wallet first!")
    if encrypt_file and password:
        storage.set_password(password, StorageEncryptionVersion.USER_PASSWORD)
    db = WalletDB('', storage=storage, upgrade=True)
    ks = BlsctKeyStore.from_view_key(view_key_hex, spend_pub_hex)
    db.put('keystore', ks.dump())
    db.put('wallet_type', 'blsct')
    db.set_keystore_encryption(False)
    wallet = Wallet(db, config=config)
    set_creation_point(wallet.blsct_sync, creation_height, creation_ts)
    wallet.save_db()
    return {'wallet': wallet, 'watching_only': True,
            'msg': 'Watch-only BLSCT wallet created. It can see balances and '
                   'history but cannot spend or stake.'}


def _create_blsct_wallet(seed_hex, *, path, config, password, encrypt_file,
                         creation_height, passphrase: str = '',
                         creation_ts: Optional[int] = None,
                         mnemonic_text: str = None):
    from .storage import WalletStorage, StorageEncryptionVersion
    from .wallet_db import WalletDB
    from .wallet import Wallet
    storage = WalletStorage(path, allow_partial_writes=config.WALLET_PARTIAL_WRITES)
    if storage.file_exists():
        raise UserFacingException("Remove the existing wallet first!")
    if encrypt_file and password:
        storage.set_password(password, StorageEncryptionVersion.USER_PASSWORD)
    db = WalletDB('', storage=storage, upgrade=True)
    ks = BlsctKeyStore.from_seed_hex(seed_hex, passphrase=passphrase or '')
    if mnemonic_text:
        # keep the full backup phrase (e.g. 26-word birthday mnemonic)
        ks.mnemonic = ' '.join(mnemonic_text.split())
    if password:
        ks.update_password(None, password)
    db.put('keystore', ks.dump())
    db.put('wallet_type', 'blsct')
    db.set_keystore_encryption(bool(password))
    wallet = Wallet(db, config=config)
    set_creation_point(wallet.blsct_sync, creation_height, creation_ts)
    wallet.save_db()
    mnemonic = bip39_entropy_to_mnemonic(bytes.fromhex(seed_hex))
    return {'seed': mnemonic, 'wallet': wallet,
            'msg': 'BLSCT wallet created. Keep the seed safe.'}


register_wallet_type('blsct')
register_constructor('blsct', Blsct_Wallet)
