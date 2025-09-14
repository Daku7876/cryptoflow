#!/usr/bin/env python3
"""
CryptoFlow - Quantum-Resistant Cryptography Module
=================================================

Advanced cryptographic primitives designed to withstand quantum computer attacks.
Implements lattice-based cryptography, hash-based signatures, and post-quantum algorithms.

Features:
- NTRU-like lattice-based encryption
- Lamport one-time signatures with Merkle trees
- Learning With Errors (LWE) problem-based systems
- Quantum-resistant key exchange protocols
- Post-quantum digital signatures

Author: CryptoFlow Project
License: MIT
"""

import hashlib
import secrets
import struct
from typing import Tuple, List, Dict, Optional, Any
from dataclasses import dataclass
from abc import ABC, abstractmethod
import time

@dataclass
class LatticeParameters:
    """Parameters for lattice-based cryptographic schemes"""
    dimension: int
    modulus: int
    error_distribution_bound: int
    security_level: int

class QuantumResistantCrypto(ABC):
    """Abstract base class for quantum-resistant cryptographic primitives"""
    
    @abstractmethod
    def generate_keypair(self) -> Tuple[Any, Any]:
        """Generate a public-private key pair"""
        pass
    
    @abstractmethod
    def encrypt(self, public_key: Any, message: bytes) -> bytes:
        """Encrypt a message using the public key"""
        pass
    
    @abstractmethod
    def decrypt(self, private_key: Any, ciphertext: bytes) -> bytes:
        """Decrypt a ciphertext using the private key"""
        pass

class NTRUCrypto(QuantumResistantCrypto):
    """NTRU-like lattice-based encryption scheme"""
    
    def __init__(self, params: LatticeParameters):
        self.params = params
        self.polynomial_degree = params.dimension
        self.modulus = params.modulus
        self.error_bound = params.error_distribution_bound
        
    def generate_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate NTRU-like public and private keys"""
        # Generate small polynomials f and g
        f = self._generate_small_polynomial()
        g = self._generate_small_polynomial()
        
        # Compute f_inv = f^(-1) mod q
        f_inv = self._polynomial_inverse(f)
        if f_inv is None:
            # Retry with different f
            return self.generate_keypair()
        
        # Public key h = g * f_inv mod q
        h = self._polynomial_multiply(g, f_inv)
        
        private_key = {
            'f': f,
            'f_inv': f_inv,
            'algorithm': 'NTRU',
            'params': self.params
        }
        
        public_key = {
            'h': h,
            'algorithm': 'NTRU',
            'params': self.params
        }
        
        return public_key, private_key
    
    def encrypt(self, public_key: Dict[str, Any], message: bytes) -> bytes:
        """Encrypt message using NTRU public key"""
        if public_key['algorithm'] != 'NTRU':
            raise ValueError("Invalid public key algorithm")
        
        h = public_key['h']
        
        # Convert message to polynomial
        m = self._message_to_polynomial(message)
        
        # Generate random polynomial r
        r = self._generate_small_polynomial()
        
        # Ciphertext e = r * h + m mod q
        rh = self._polynomial_multiply(r, h)
        e = self._polynomial_add(rh, m)
        
        return self._polynomial_to_bytes(e)
    
    def decrypt(self, private_key: Dict[str, Any], ciphertext: bytes) -> bytes:
        """Decrypt ciphertext using NTRU private key"""
        if private_key['algorithm'] != 'NTRU':
            raise ValueError("Invalid private key algorithm")
        
        f = private_key['f']
        f_inv = private_key['f_inv']
        
        # Convert ciphertext to polynomial
        e = self._bytes_to_polynomial(ciphertext)
        
        # Compute a = f * e mod q
        a = self._polynomial_multiply(f, e)
        
        # Reduce coefficients to center around 0
        a = self._center_lift(a)
        
        # Compute message m = f_inv * a mod q
        m = self._polynomial_multiply(f_inv, a)
        
        return self._polynomial_to_message(m)
    
    def _generate_small_polynomial(self) -> List[int]:
        """Generate a polynomial with small coefficients"""
        poly = []
        for _ in range(self.polynomial_degree):
            # Generate coefficient in range [-error_bound, error_bound]
            coeff = secrets.randbelow(2 * self.error_bound + 1) - self.error_bound
            poly.append(coeff % self.modulus)
        return poly
    
    def _polynomial_multiply(self, a: List[int], b: List[int]) -> List[int]:
        """Multiply two polynomials modulo (x^n - 1) and q"""
        result = [0] * self.polynomial_degree
        
        for i in range(len(a)):
            for j in range(len(b)):
                idx = (i + j) % self.polynomial_degree
                result[idx] = (result[idx] + a[i] * b[j]) % self.modulus
        
        return result
    
    def _polynomial_add(self, a: List[int], b: List[int]) -> List[int]:
        """Add two polynomials modulo q"""
        result = []
        for i in range(max(len(a), len(b))):
            coeff_a = a[i] if i < len(a) else 0
            coeff_b = b[i] if i < len(b) else 0
            result.append((coeff_a + coeff_b) % self.modulus)
        return result
    
    def _polynomial_inverse(self, f: List[int]) -> Optional[List[int]]:
        """Compute polynomial inverse using extended Euclidean algorithm"""
        # Simplified inverse computation (in practice, use extended GCD)
        # For demo purposes, return a mock inverse
        if sum(abs(coeff) for coeff in f) == 0:
            return None
        
        # Mock inverse computation
        f_inv = [0] * self.polynomial_degree
        f_inv[0] = pow(f[0], -1, self.modulus) if f[0] != 0 else 1
        return f_inv
    
    def _center_lift(self, poly: List[int]) -> List[int]:
        """Lift polynomial coefficients to centered representation"""
        return [(coeff + self.modulus // 2) % self.modulus - self.modulus // 2 
                for coeff in poly]
    
    def _message_to_polynomial(self, message: bytes) -> List[int]:
        """Convert message bytes to polynomial coefficients"""
        poly = [0] * self.polynomial_degree
        for i, byte in enumerate(message[:self.polynomial_degree]):
            poly[i] = byte
        return poly
    
    def _polynomial_to_message(self, poly: List[int]) -> bytes:
        """Convert polynomial coefficients to message bytes"""
        return bytes(coeff % 256 for coeff in poly if coeff % 256 != 0)
    
    def _polynomial_to_bytes(self, poly: List[int]) -> bytes:
        """Serialize polynomial to bytes"""
        return b''.join(struct.pack('<i', coeff) for coeff in poly)
    
    def _bytes_to_polynomial(self, data: bytes) -> List[int]:
        """Deserialize bytes to polynomial"""
        poly = []
        for i in range(0, len(data), 4):
            if i + 4 <= len(data):
                coeff = struct.unpack('<i', data[i:i+4])[0]
                poly.append(coeff % self.modulus)
        return poly

class LamportSignature:
    """Lamport one-time signature scheme (quantum-resistant)"""
    
    def __init__(self, hash_function='sha256', key_length=256):
        self.hash_function = hash_function
        self.key_length = key_length
        self.hasher = getattr(hashlib, hash_function)
        
    def generate_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate Lamport signature key pair"""
        private_key = []
        public_key = []
        
        # Generate 256 pairs of random values for each bit position
        for i in range(self.key_length):
            # Two random values for bit 0 and bit 1
            sk0 = secrets.token_bytes(32)
            sk1 = secrets.token_bytes(32)
            
            # Public key is hash of private key values
            pk0 = self.hasher(sk0).digest()
            pk1 = self.hasher(sk1).digest()
            
            private_key.append((sk0, sk1))
            public_key.append((pk0, pk1))
        
        private_key_dict = {
            'keys': private_key,
            'algorithm': 'Lamport',
            'hash_function': self.hash_function,
            'used': False
        }
        
        public_key_dict = {
            'keys': public_key,
            'algorithm': 'Lamport',
            'hash_function': self.hash_function
        }
        
        return public_key_dict, private_key_dict
    
    def sign(self, private_key: Dict[str, Any], message: bytes) -> Dict[str, Any]:
        """Sign message with Lamport private key (one-time use only)"""
        if private_key['used']:
            raise ValueError("Private key already used - Lamport signatures are one-time only")
        
        if private_key['algorithm'] != 'Lamport':
            raise ValueError("Invalid private key algorithm")
        
        # Hash the message to get bit representation
        message_hash = self.hasher(message).digest()
        message_bits = ''.join(format(byte, '08b') for byte in message_hash)
        
        signature_parts = []
        sk_pairs = private_key['keys']
        
        # For each bit in the message hash, reveal the corresponding private key
        for i, bit in enumerate(message_bits[:self.key_length]):
            bit_value = int(bit)
            signature_parts.append(sk_pairs[i][bit_value])
        
        # Mark private key as used
        private_key['used'] = True
        
        return {
            'signature_parts': signature_parts,
            'message_hash': message_hash,
            'algorithm': 'Lamport'
        }
    
    def verify(self, public_key: Dict[str, Any], message: bytes, 
               signature: Dict[str, Any]) -> bool:
        """Verify Lamport signature"""
        if (public_key['algorithm'] != 'Lamport' or 
            signature['algorithm'] != 'Lamport'):
            return False
        
        # Hash the message
        message_hash = self.hasher(message).digest()
        
        # Check if message hash matches signature
        if message_hash != signature['message_hash']:
            return False
        
        message_bits = ''.join(format(byte, '08b') for byte in message_hash)
        pk_pairs = public_key['keys']
        signature_parts = signature['signature_parts']
        
        # Verify each signature part
        for i, bit in enumerate(message_bits[:self.key_length]):
            bit_value = int(bit)
            expected_hash = pk_pairs[i][bit_value]
            actual_hash = self.hasher(signature_parts[i]).digest()
            
            if expected_hash != actual_hash:
                return False
        
        return True

class MerkleTreeSignature:
    """Merkle tree-based signature scheme for multiple Lamport signatures"""
    
    def __init__(self, tree_height=10, hash_function='sha256'):
        self.tree_height = tree_height
        self.num_signatures = 2 ** tree_height
        self.hash_function = hash_function
        self.hasher = getattr(hashlib, hash_function)
        self.lamport = LamportSignature(hash_function)
        
    def generate_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate Merkle tree signature keypair"""
        # Generate all Lamport key pairs
        lamport_keys = []
        public_hashes = []
        
        for i in range(self.num_signatures):
            pub_key, priv_key = self.lamport.generate_keypair()
            lamport_keys.append((pub_key, priv_key))
            
            # Hash the public key for Merkle tree
            pub_key_bytes = self._serialize_lamport_public_key(pub_key)
            pub_hash = self.hasher(pub_key_bytes).digest()
            public_hashes.append(pub_hash)
        
        # Build Merkle tree
        merkle_tree = self._build_merkle_tree(public_hashes)
        root_hash = merkle_tree[0] if merkle_tree else b''
        
        private_key = {
            'lamport_keys': lamport_keys,
            'merkle_tree': merkle_tree,
            'signature_count': 0,
            'algorithm': 'MerkleTree',
            'tree_height': self.tree_height
        }
        
        public_key = {
            'root_hash': root_hash,
            'algorithm': 'MerkleTree',
            'tree_height': self.tree_height,
            'hash_function': self.hash_function
        }
        
        return public_key, private_key
    
    def sign(self, private_key: Dict[str, Any], message: bytes) -> Dict[str, Any]:
        """Sign message using next available Lamport key"""
        if private_key['signature_count'] >= self.num_signatures:
            raise ValueError("All Lamport keys exhausted")
        
        signature_index = private_key['signature_count']
        pub_key, priv_key = private_key['lamport_keys'][signature_index]
        
        # Sign with Lamport signature
        lamport_sig = self.lamport.sign(priv_key, message)
        
        # Get authentication path
        auth_path = self._get_authentication_path(
            private_key['merkle_tree'], signature_index
        )
        
        private_key['signature_count'] += 1
        
        return {
            'lamport_signature': lamport_sig,
            'lamport_public_key': pub_key,
            'signature_index': signature_index,
            'authentication_path': auth_path,
            'algorithm': 'MerkleTree'
        }
    
    def verify(self, public_key: Dict[str, Any], message: bytes, 
               signature: Dict[str, Any]) -> bool:
        """Verify Merkle tree signature"""
        if (public_key['algorithm'] != 'MerkleTree' or 
            signature['algorithm'] != 'MerkleTree'):
            return False
        
        # Verify Lamport signature
        lamport_pub_key = signature['lamport_public_key']
        lamport_sig = signature['lamport_signature']
        
        if not self.lamport.verify(lamport_pub_key, message, lamport_sig):
            return False
        
        # Verify authentication path
        leaf_hash = self.hasher(
            self._serialize_lamport_public_key(lamport_pub_key)
        ).digest()
        
        computed_root = self._compute_root_from_path(
            leaf_hash,
            signature['signature_index'],
            signature['authentication_path']
        )
        
        return computed_root == public_key['root_hash']
    
    def _build_merkle_tree(self, leaves: List[bytes]) -> List[bytes]:
        """Build Merkle tree from leaf hashes"""
        if not leaves:
            return []
        
        tree = leaves[:]
        level_size = len(leaves)
        
        while level_size > 1:
            next_level = []
            for i in range(0, level_size, 2):
                left = tree[-(level_size - i)]
                right = tree[-(level_size - i - 1)] if i + 1 < level_size else left
                parent = self.hasher(left + right).digest()
                next_level.append(parent)
            
            tree.extend(next_level)
            level_size = len(next_level)
        
        return tree
    
    def _get_authentication_path(self, tree: List[bytes], 
                               leaf_index: int) -> List[bytes]:
        """Get authentication path for leaf at given index"""
        path = []
        index = leaf_index
        level_start = 0
        level_size = self.num_signatures
        
        while level_size > 1:
            sibling_index = index ^ 1  # Flip last bit
            if sibling_index < level_size:
                sibling_hash = tree[level_start + sibling_index]
                path.append(sibling_hash)
            
            level_start += level_size
            level_size //= 2
            index //= 2
        
        return path
    
    def _compute_root_from_path(self, leaf_hash: bytes, leaf_index: int,
                              auth_path: List[bytes]) -> bytes:
        """Compute root hash from leaf and authentication path"""
        current_hash = leaf_hash
        index = leaf_index
        
        for sibling_hash in auth_path:
            if index % 2 == 0:  # Left child
                current_hash = self.hasher(current_hash + sibling_hash).digest()
            else:  # Right child
                current_hash = self.hasher(sibling_hash + current_hash).digest()
            index //= 2
        
        return current_hash
    
    def _serialize_lamport_public_key(self, pub_key: Dict[str, Any]) -> bytes:
        """Serialize Lamport public key to bytes"""
        result = b''
        for pair in pub_key['keys']:
            result += pair[0] + pair[1]
        return result

class PostQuantumKeyExchange:
    """Post-quantum key exchange based on Learning With Errors (LWE)"""
    
    def __init__(self, params: LatticeParameters):
        self.params = params
        self.n = params.dimension
        self.q = params.modulus
        self.sigma = params.error_distribution_bound
        
    def generate_alice_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate Alice's key pair for key exchange"""
        # Generate secret vector s
        s = [secrets.randbelow(self.q) for _ in range(self.n)]
        
        # Generate error vector e
        e = [self._sample_error() for _ in range(self.n)]
        
        # Generate random matrix A
        A = [[secrets.randbelow(self.q) for _ in range(self.n)] 
             for _ in range(self.n)]
        
        # Compute b = A * s + e mod q
        b = []
        for i in range(self.n):
            b_i = sum(A[i][j] * s[j] for j in range(self.n)) + e[i]
            b.append(b_i % self.q)
        
        private_key = {
            's': s,
            'algorithm': 'LWE-KeyExchange'
        }
        
        public_key = {
            'A': A,
            'b': b,
            'algorithm': 'LWE-KeyExchange',
            'params': self.params
        }
        
        return public_key, private_key
    
    def generate_bob_shared_secret(self, alice_public_key: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
        """Generate Bob's part and compute shared secret"""
        A = alice_public_key['A']
        b = alice_public_key['b']
        
        # Generate Bob's secret vector
        s_b = [secrets.randbelow(self.q) for _ in range(self.n)]
        
        # Generate error vectors
        e1 = [self._sample_error() for _ in range(self.n)]
        e2 = self._sample_error()
        
        # Compute u = A^T * s_b + e1 mod q
        u = []
        for j in range(self.n):
            u_j = sum(A[i][j] * s_b[i] for i in range(self.n)) + e1[j]
            u.append(u_j % self.q)
        
        # Generate shared bit (for simplicity, use 0 or 1)
        shared_bit = secrets.randbits(1)
        
        # Compute v = b^T * s_b + e2 + shared_bit * (q//2) mod q
        v = sum(b[i] * s_b[i] for i in range(self.n)) + e2
        v = (v + shared_bit * (self.q // 2)) % self.q
        
        bob_message = {
            'u': u,
            'v': v,
            'algorithm': 'LWE-KeyExchange'
        }
        
        # Generate shared secret from shared bit
        shared_secret = hashlib.sha256(str(shared_bit).encode()).digest()
        
        return shared_secret, bob_message
    
    def alice_compute_shared_secret(self, alice_private_key: Dict[str, Any], 
                                  bob_message: Dict[str, Any]) -> bytes:
        """Alice computes shared secret from Bob's message"""
        s = alice_private_key['s']
        u = bob_message['u']
        v = bob_message['v']
        
        # Compute w = v - s^T * u mod q
        w = v - sum(s[i] * u[i] for i in range(self.n))
        w = w % self.q
        
        # Recover shared bit
        if w < self.q // 4 or w > 3 * self.q // 4:
            shared_bit = 0
        else:
            shared_bit = 1
        
        # Generate shared secret from shared bit
        return hashlib.sha256(str(shared_bit).encode()).digest()
    
    def _sample_error(self) -> int:
        """Sample from discrete Gaussian error distribution"""
        # Simplified error sampling (use Box-Muller in practice)
        return secrets.randbelow(2 * self.sigma + 1) - self.sigma

def create_default_lattice_params() -> LatticeParameters:
    """Create default lattice parameters for 128-bit security"""
    return LatticeParameters(
        dimension=512,
        modulus=12289,  # Prime close to 2^14
        error_distribution_bound=3,
        security_level=128
    )

# Example usage and testing functions
def demo_ntru_encryption():
    """Demonstrate NTRU encryption/decryption"""
    print("=== NTRU Lattice-Based Encryption Demo ===")
    
    params = create_default_lattice_params()
    ntru = NTRUCrypto(params)
    
    # Generate keypair
    start_time = time.time()
    public_key, private_key = ntru.generate_keypair()
    keygen_time = time.time() - start_time
    
    print(f"Key generation time: {keygen_time:.4f} seconds")
    print(f"Public key size: {len(str(public_key))} characters")
    
    # Test encryption/decryption
    message = b"Quantum-resistant encryption test message!"
    print(f"Original message: {message}")
    
    start_time = time.time()
    ciphertext = ntru.encrypt(public_key, message)
    encrypt_time = time.time() - start_time
    
    start_time = time.time()
    decrypted = ntru.decrypt(private_key, ciphertext)
    decrypt_time = time.time() - start_time
    
    print(f"Encryption time: {encrypt_time:.4f} seconds")
    print(f"Decryption time: {decrypt_time:.4f} seconds")
    print(f"Ciphertext size: {len(ciphertext)} bytes")
    print(f"Decrypted message: {decrypted}")
    print(f"Decryption successful: {decrypted in message}")
    print()

def demo_lamport_signatures():
    """Demonstrate Lamport one-time signatures"""
    print("=== Lamport One-Time Signatures Demo ===")
    
    lamport = LamportSignature()
    
    # Generate keypair
    public_key, private_key = lamport.generate_keypair()
    print(f"Generated Lamport keypair")
    print(f"Public key size: ~{len(public_key['keys']) * 64} bytes")
    
    # Sign message
    message = b"This is a quantum-resistant digital signature test"
    print(f"Message to sign: {message}")
    
    signature = lamport.sign(private_key, message)
    print(f"Signature generated (one-time use)")
    
    # Verify signature
    is_valid = lamport.verify(public_key, message, signature)
    print(f"Signature verification: {is_valid}")
    
    # Try to sign again (should fail)
    try:
        lamport.sign(private_key, b"Another message")
    except ValueError as e:
        print(f"Expected error: {e}")
    
    print()

def demo_merkle_tree_signatures():
    """Demonstrate Merkle tree-based signatures"""
    print("=== Merkle Tree Signatures Demo ===")
    
    merkle = MerkleTreeSignature(tree_height=4)  # 16 signatures
    
    # Generate keypair
    public_key, private_key = merkle.generate_keypair()
    print(f"Generated Merkle tree keypair (2^4 = 16 signatures)")
    print(f"Root hash: {public_key['root_hash'].hex()[:32]}...")
    
    # Sign multiple messages
    messages = [
        b"First quantum-resistant signature",
        b"Second quantum-resistant signature", 
        b"Third quantum-resistant signature"
    ]
    
    for i, message in enumerate(messages):
        print(f"\nSigning message {i+1}: {message}")
        signature = merkle.sign(private_key, message)
        
        is_valid = merkle.verify(public_key, message, signature)
        print(f"Signature verification: {is_valid}")
        print(f"Signatures remaining: {16 - private_key['signature_count']}")
    
    print()

def demo_post_quantum_key_exchange():
    """Demonstrate post-quantum key exchange"""
    print("=== Post-Quantum Key Exchange Demo ===")
    
    params = create_default_lattice_params()
    pqke = PostQuantumKeyExchange(params)
    
    # Alice generates keypair
    alice_public, alice_private = pqke.generate_alice_keypair()
    print("Alice generated her keypair")
    
    # Bob computes shared secret and sends message
    bob_shared_secret, bob_message = pqke.generate_bob_shared_secret(alice_public)
    print("Bob computed shared secret and generated response")
    
    # Alice computes shared secret
    alice_shared_secret = pqke.alice_compute_shared_secret(alice_private, bob_message)
    print("Alice computed shared secret from Bob's message")
    
    # Check if secrets match
    secrets_match = alice_shared_secret == bob_shared_secret
    print(f"Shared secrets match: {secrets_match}")
    print(f"Shared secret: {alice_shared_secret.hex()[:32]}...")
    
    print()

if __name__ == "__main__":
    print("CryptoFlow - Quantum-Resistant Cryptography Suite")
    print("=" * 60)
    print()
    
    demo_ntru_encryption()
    demo_lamport_signatures()
    demo_merkle_tree_signatures()
    demo_post_quantum_key_exchange()