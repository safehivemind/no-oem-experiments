"""Local transaction runner. Holds only the existing testnet gas/owner key.
Hardware secrets never enter this process; it relays signed evidence/ciphertexts.
"""
import json
import time
from pathlib import Path
from web3 import Web3
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_abi import encode
from eth_utils import keccak

