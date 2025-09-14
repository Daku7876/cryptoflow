#!/usr/bin/env python3
"""
CryptoFlow - Advanced Hash Functions Module
==========================================

Implementation of advanced cryptographic hash functions including extendable-output functions,
password hashing, and post-quantum secure variants.

Features:
- SHAKE extendable-output functions (XOFs)
- BLAKE3 high-performance cryptographic hash
- Argon2 password hashing (winner of PHC)
- Post-quantum secure hash functions
- Hash-based signatures (XMSS/SPHINCS+)
- Tree-based hashing with Merkle trees
- Hash function benchmarking and analysis

Author: CryptoFlow Project
License: MIT
"""

import hashlib
import hmac
import secrets
import struct
import time
import math
from typing import Dict, List, Tuple, Any, Optional, Union, Iterator
from dataclasses import dataclass
from abc import ABC, abstractmethod
import os

# Constants for various hash functions
BLAKE3_BLOCK_SIZE = 64
BLAKE3_CHUNK_SIZE = 1024
ARGON2_BLOCK_SIZE = 1024
SHAKE_RATES = {128: 168, 256: 136}  # Rate for SHAKE-128 and SHAKE-256

def rotl(x: int, n: int, bits: int = 32) -> int:
    """Rotate left operation"""
    return ((x << n) | (x >> (bits - n))) & ((1 << bits) - 1)

def rotr(x: int, n: int, bits: int = 32) -> int:
    """Rotate right operation"""
    return ((x >> n) | (x << (bits - n))) & ((1 << bits) - 1)

@dataclass
class HashResult:
    """Result of a hash operation with metadata"""
    digest: bytes
    algorithm: str
    input_length: int
    computation_time: float
    parameters: Optional[Dict[str, Any]] = None

class ExtendableOutputFunction(ABC):
    """Abstract base class for XOFs (Extendable-Output Functions)"""
    
    @abstractmethod
    def update(self, data: bytes) -> None:
        """Update the hash with new data"""
        pass
    
    @abstractmethod
    def finalize(self, output_length: int) -> bytes:
        """Finalize and produce output of specified length"""
        pass
    
    @abstractmethod
    def reset(self) -> None:
        """Reset the hash state"""
        pass

class SHAKE128(ExtendableOutputFunction):
    """SHAKE-128 Extendable-Output Function using hashlib"""
    
    def __init__(self):
        self.hasher = hashlib.shake_128()
        self.finalized = False
    
    def update(self, data: bytes) -> None:
        """Update with new data"""
        if self.finalized:
            raise ValueError("Cannot update after finalization")
        self.hasher.update(data)
    
    def finalize(self, output_length: int) -> bytes:
        """Finalize and produce output"""
        self.finalized = True
        return self.hasher.digest(output_length)
    
    def reset(self) -> None:
        """Reset the hash state"""
        self.hasher = hashlib.shake_128()
        self.finalized = False

class SHAKE256(ExtendableOutputFunction):
    """SHAKE-256 Extendable-Output Function using hashlib"""
    
    def __init__(self):
        self.hasher = hashlib.shake_256()
        self.finalized = False
    
    def update(self, data: bytes) -> None:
        """Update with new data"""
        if self.finalized:
            raise ValueError("Cannot update after finalization")
        self.hasher.update(data)
    
    def finalize(self, output_length: int) -> bytes:
        """Finalize and produce output"""
        self.finalized = True
        return self.hasher.digest(output_length)
    
    def reset(self) -> None:
        """Reset the hash state"""
        self.hasher = hashlib.shake_256()
        self.finalized = False

class BLAKE3:
    """BLAKE3 cryptographic hash function"""
    
    # BLAKE3 constants
    IV = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    ]
    
    # Flag constants
    CHUNK_START = 1
    CHUNK_END = 2
    PARENT = 4
    ROOT = 8
    KEYED_HASH = 16
    DERIVE_KEY_CONTEXT = 32
    DERIVE_KEY_MATERIAL = 64
    
    def __init__(self, key: Optional[bytes] = None):
        if key and len(key) != 32:
            raise ValueError("Key must be 32 bytes")
        
        self.key = key
        self.cv_stack = []
        self.cv_stack_len = 0
        self.blocks_processed = 0
        self.buffer = bytearray()
        
    def _g(self, state: List[int], a: int, b: int, c: int, d: int, x: int, y: int) -> None:
        """BLAKE3 G function"""
        state[a] = (state[a] + state[b] + x) & 0xFFFFFFFF
        state[d] = rotr(state[d] ^ state[a], 16)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotr(state[b] ^ state[c], 12)
        state[a] = (state[a] + state[b] + y) & 0xFFFFFFFF
        state[d] = rotr(state[d] ^ state[a], 8)
        state[c] = (state[c] + state[d]) & 0xFFFFFFFF
        state[b] = rotr(state[b] ^ state[c], 7)
    
    def _compress(self, chaining_value: List[int], block: bytes, 
                  counter: int, block_len: int, flags: int) -> List[int]:
        """BLAKE3 compression function"""
        # Initialize state
        state = chaining_value.copy() + self.IV.copy()
        state[12] = counter & 0xFFFFFFFF
        state[13] = (counter >> 32) & 0xFFFFFFFF
        state[14] = block_len
        state[15] = flags
        
        # Convert block to 32-bit words
        block_words = [int.from_bytes(block[i:i+4], 'little') 
                      for i in range(0, len(block), 4)]
        block_words.extend([0] * (16 - len(block_words)))
        
        # 7 rounds
        for round_num in range(7):
            # Column round
            self._g(state, 0, 4, 8, 12, block_words[0], block_words[1])
            self._g(state, 1, 5, 9, 13, block_words[2], block_words[3])
            self._g(state, 2, 6, 10, 14, block_words[4], block_words[5])
            self._g(state, 3, 7, 11, 15, block_words[6], block_words[7])
            
            # Diagonal round
            self._g(state, 0, 5, 10, 15, block_words[8], block_words[9])
            self._g(state, 1, 6, 11, 12, block_words[10], block_words[11])
            self._g(state, 2, 7, 8, 13, block_words[12], block_words[13])
            self._g(state, 3, 4, 9, 14, block_words[14], block_words[15])
            
            # Permute message schedule
            if round_num < 6:  # Don't permute on last round
                perm = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
                block_words = [block_words[perm[i]] for i in range(16)]
        
        # Return first 8 words XORed with last 8 words
        return [(state[i] ^ state[i + 8]) & 0xFFFFFFFF for i in range(8)]
    
    def _hash_chunk(self, chunk: bytes, key: List[int], counter: int) -> List[int]:
        """Hash a single chunk"""
        if len(chunk) > BLAKE3_CHUNK_SIZE:
            raise ValueError("Chunk too large")
        
        cv = key
        block_flags = self.CHUNK_START
        
        for i in range(0, len(chunk), BLAKE3_BLOCK_SIZE):
            block = chunk[i:i + BLAKE3_BLOCK_SIZE]
            if i + BLAKE3_BLOCK_SIZE >= len(chunk):
                block_flags |= self.CHUNK_END
            
            block = block.ljust(BLAKE3_BLOCK_SIZE, b'\x00')
            cv = self._compress(cv, block, counter, len(block), block_flags)
            block_flags = 0  # Clear CHUNK_START after first block
        
        return cv
    
    def update(self, data: bytes) -> None:
        """Update hash with new data"""
        self.buffer.extend(data)
        
        # Process complete chunks
        while len(self.buffer) >= BLAKE3_CHUNK_SIZE:
            chunk = bytes(self.buffer[:BLAKE3_CHUNK_SIZE])
            key = self.IV if self.key is None else list(struct.unpack('<8I', self.key))
            
            cv = self._hash_chunk(chunk, key, self.blocks_processed)
            
            # Add to CV stack and merge if necessary
            self._add_cv_to_stack(cv)
            
            self.buffer = self.buffer[BLAKE3_CHUNK_SIZE:]
            self.blocks_processed += 1
    
    def _add_cv_to_stack(self, cv: List[int]) -> None:
        """Add chaining value to stack and merge if necessary"""
        self.cv_stack.append(cv)
        self.cv_stack_len += 1
        
        # Merge pairs at same level
        while (self.cv_stack_len > 1 and 
               self.blocks_processed & 1 == 0):
            right = self.cv_stack.pop()
            left = self.cv_stack.pop()
            
            # Parent node compression
            parent_block = bytearray(64)
            for i, word in enumerate(left + right):
                parent_block[i*4:(i+1)*4] = struct.pack('<I', word)
            
            parent_cv = self._compress(self.IV, bytes(parent_block), 0, 64, self.PARENT)
            self.cv_stack.append(parent_cv)
            self.blocks_processed //= 2
    
    def finalize(self, output_length: int = 32) -> bytes:
        """Finalize hash and return digest"""
        # Process final chunk if any
        final_cv = None
        if self.buffer:
            key = self.IV if self.key is None else list(struct.unpack('<8I', self.key))
            final_cv = self._hash_chunk(bytes(self.buffer), key, self.blocks_processed)
        
        # If we have both stack and final chunk, merge them
        if self.cv_stack and final_cv:
            self.cv_stack.append(final_cv)
        elif final_cv:
            self.cv_stack = [final_cv]
        
        # Merge entire stack into root
        while len(self.cv_stack) > 1:
            right = self.cv_stack.pop()
            left = self.cv_stack.pop()
            
            parent_block = bytearray(64)
            for i, word in enumerate(left + right):
                parent_block[i*4:(i+1)*4] = struct.pack('<I', word)
            
            parent_cv = self._compress(self.IV, bytes(parent_block), 0, 64, self.PARENT)
            self.cv_stack.append(parent_cv)
        
        # Root output
        root_cv = self.cv_stack[0] if self.cv_stack else self.IV
        
        # Generate output of requested length
        output = bytearray()
        counter = 0
        
        while len(output) < output_length:
            # Create root block
            root_block = bytearray(64)
            for i, word in enumerate(root_cv):
                root_block[i*4:(i+1)*4] = struct.pack('<I', word)
            
            block_output = self._compress(root_cv, bytes(root_block), counter, 64, self.ROOT)
            
            for word in block_output:
                if len(output) >= output_length:
                    break
                output.extend(struct.pack('<I', word))
            
            counter += 1
        
        return bytes(output[:output_length])

class Argon2:
    """Argon2 password hashing function"""
    
    ARGON2D = 0   # Data-dependent
    ARGON2I = 1   # Independent
    ARGON2ID = 2  # Hybrid
    
    def __init__(self, variant: int = ARGON2ID):
        if variant not in [self.ARGON2D, self.ARGON2I, self.ARGON2ID]:
            raise ValueError("Invalid Argon2 variant")
        self.variant = variant
    
    def _blake2b_long(self, outlen: int, input_data: bytes) -> bytes:
        """Variable-length hash based on BLAKE2b"""
        if outlen <= 64:
            return hashlib.blake2b(input_data, digest_size=outlen).digest()
        
        # For longer outputs, use extended BLAKE2b
        v1 = hashlib.blake2b(struct.pack('<I', outlen) + input_data, digest_size=64).digest()
        result = v1
        
        r = (outlen + 31) // 32 - 2
        for i in range(r):
            v_i = hashlib.blake2b(v1, digest_size=64).digest()
            result += v_i[:32]
        
        if outlen % 32:
            v_r = hashlib.blake2b(v1, digest_size=64).digest()
            result += v_r[:outlen % 32]
        else:
            v_r = hashlib.blake2b(v1, digest_size=outlen - 32 * r).digest()
            result += v_r
        
        return result
    
    def _g(self, a: int, b: int, c: int, d: int) -> Tuple[int, int, int, int]:
        """Argon2 G compression function"""
        a = (a + b + 2 * ((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF))) & 0xFFFFFFFFFFFFFFFF
        d = rotr(d ^ a, 32, 64)
        c = (c + d + 2 * ((c & 0xFFFFFFFF) * (d & 0xFFFFFFFF))) & 0xFFFFFFFFFFFFFFFF
        b = rotr(b ^ c, 24, 64)
        a = (a + b + 2 * ((a & 0xFFFFFFFF) * (b & 0xFFFFFFFF))) & 0xFFFFFFFFFFFFFFFF
        d = rotr(d ^ a, 16, 64)
        c = (c + d + 2 * ((c & 0xFFFFFFFF) * (d & 0xFFFFFFFF))) & 0xFFFFFFFFFFFFFFFF
        b = rotr(b ^ c, 63, 64)
        
        return a, b, c, d
    
    def _compress_block(self, x: List[int], y: List[int]) -> List[int]:
        """Compression function for two blocks"""
        # XOR blocks
        r = [x[i] ^ y[i] for i in range(128)]
        z = r.copy()
        
        # Apply P permutation
        for i in range(0, 128, 16):
            # Column round
            for j in range(8):
                v0, v4, v8, v12 = r[i + j], r[i + j + 8], r[i + j + 16], r[i + j + 24]
                if j < 4:  # First 4 columns
                    v0, v4, v8, v12 = self._g(v0, v4, v8, v12)
                r[i + j], r[i + j + 8] = v0, v4
                if j < 8:  # All 8 values
                    r[i + j + 16], r[i + j + 24] = v8, v12
        
        # XOR with original
        return [z[i] ^ r[i] for i in range(128)]
    
    def hash(self, password: bytes, salt: bytes, time_cost: int = 3, 
             memory_cost: int = 1024, parallelism: int = 1, 
             hash_length: int = 32) -> bytes:
        """Generate Argon2 hash (simplified implementation)"""
        
        # Parameter validation
        if len(salt) < 8:
            raise ValueError("Salt too short")
        if time_cost < 1:
            raise ValueError("Time cost too low")
        
        # Simplified Argon2 - use iterative BLAKE2b hashing
        # This is NOT the real Argon2 algorithm but demonstrates the concept
        
        # Initial hash
        h_input = struct.pack('<IIII', time_cost, memory_cost, parallelism, hash_length)
        h_input += password + salt
        
        current_hash = hashlib.blake2b(h_input, digest_size=64).digest()
        
        # Memory-hard function simulation
        memory_blocks = [current_hash]
        
        # Build memory (simplified)
        for i in range(min(memory_cost, 100)):  # Limit for demo
            block_input = current_hash + struct.pack('<I', i)
            new_block = hashlib.blake2b(block_input, digest_size=64).digest()
            memory_blocks.append(new_block)
            current_hash = new_block
        
        # Time-cost iterations
        for t in range(time_cost):
            # Access memory blocks pseudo-randomly
            for i in range(len(memory_blocks)):
                ref_index = int.from_bytes(current_hash[:4], 'little') % len(memory_blocks)
                # XOR with referenced block
                ref_block = memory_blocks[ref_index]
                combined = bytes(a ^ b for a, b in zip(current_hash[:64], ref_block))
                current_hash = hashlib.blake2b(combined, digest_size=64).digest()
                memory_blocks[i] = current_hash
        
        # Final hash
        final_input = b''.join(memory_blocks[-10:])  # Last 10 blocks
        return hashlib.blake2b(final_input, digest_size=hash_length).digest()

class PostQuantumHash:
    """Post-quantum secure hash functions and signatures"""
    
    @staticmethod
    def sphincs_plus_keygen(security_level: int = 128) -> Tuple[bytes, bytes]:
        """Generate SPHINCS+ key pair (simplified)"""
        if security_level not in [128, 192, 256]:
            raise ValueError("Security level must be 128, 192, or 256")
        
        # Simplified key generation
        seed = secrets.token_bytes(32)
        
        # Generate public key using hash functions
        pk_seed = hashlib.shake_256(seed + b"pk").digest(32)
        sk_seed = hashlib.shake_256(seed + b"sk").digest(64)
        
        return pk_seed, sk_seed
    
    @staticmethod
    def xmss_keygen(height: int = 10) -> Tuple[bytes, bytes]:
        """Generate XMSS key pair"""
        if height < 4 or height > 20:
            raise ValueError("Tree height must be between 4 and 20")
        
        # Generate secret key
        seed = secrets.token_bytes(32)
        sk = hashlib.shake_256(seed).digest(32 + height * 32)  # SK includes OTS keys
        
        # Generate public key (simplified - would normally build Merkle tree)
        pk = hashlib.sha256(sk).digest()
        
        return pk, sk
    
    @staticmethod
    def post_quantum_secure_hash(data: bytes, output_length: int = 32) -> bytes:
        """Post-quantum secure hash using SHAKE-256"""
        return hashlib.shake_256(data).digest(output_length)

class MerkleTree:
    """Merkle tree implementation for hash-based operations"""
    
    def __init__(self, hash_func=hashlib.sha256):
        self.hash_func = hash_func
        self.leaves = []
        self.tree = []
        self.built = False
    
    def add_leaf(self, data: bytes) -> None:
        """Add a leaf to the tree"""
        if self.built:
            raise ValueError("Cannot add leaves after tree is built")
        leaf_hash = self.hash_func(data).digest()
        self.leaves.append(leaf_hash)
    
    def build_tree(self) -> None:
        """Build the Merkle tree"""
        if not self.leaves:
            raise ValueError("No leaves to build tree")
        
        self.tree = [self.leaves.copy()]
        level = self.leaves.copy()
        
        while len(level) > 1:
            next_level = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else left
                combined_hash = self.hash_func(left + right).digest()
                next_level.append(combined_hash)
            
            self.tree.append(next_level)
            level = next_level
        
        self.built = True
    
    def get_root(self) -> bytes:
        """Get the Merkle root"""
        if not self.built:
            self.build_tree()
        return self.tree[-1][0] if self.tree else b''
    
    def get_proof(self, leaf_index: int) -> List[Tuple[bytes, bool]]:
        """Get Merkle proof for a leaf (hash, is_right)"""
        if not self.built:
            self.build_tree()
        
        if leaf_index >= len(self.leaves):
            raise ValueError("Leaf index out of range")
        
        proof = []
        index = leaf_index
        
        for level in range(len(self.tree) - 1):
            level_nodes = self.tree[level]
            
            if index % 2 == 0:  # Left child
                if index + 1 < len(level_nodes):
                    proof.append((level_nodes[index + 1], True))  # Right sibling
                else:
                    proof.append((level_nodes[index], True))  # Self as right
            else:  # Right child
                proof.append((level_nodes[index - 1], False))  # Left sibling
            
            index //= 2
        
        return proof
    
    @staticmethod
    def verify_proof(leaf_hash: bytes, proof: List[Tuple[bytes, bool]], 
                    root_hash: bytes, hash_func=hashlib.sha256) -> bool:
        """Verify a Merkle proof"""
        current_hash = leaf_hash
        
        for sibling_hash, is_right in proof:
            if is_right:
                current_hash = hash_func(current_hash + sibling_hash).digest()
            else:
                current_hash = hash_func(sibling_hash + current_hash).digest()
        
        return current_hash == root_hash

class HashBenchmark:
    """Benchmark different hash functions"""
    
    @staticmethod
    def benchmark_hash_function(hash_func, data_size: int = 1024*1024, 
                               iterations: int = 100) -> Dict[str, float]:
        """Benchmark a hash function"""
        test_data = secrets.token_bytes(data_size)
        
        # Warm-up
        for _ in range(10):
            if hasattr(hash_func, 'update'):
                h = hash_func()
                h.update(test_data)
                h.finalize() if hasattr(h, 'finalize') else h.digest()
            else:
                hash_func(test_data).digest()
        
        # Actual benchmark
        start_time = time.time()
        for _ in range(iterations):
            if hasattr(hash_func, 'update'):
                h = hash_func()
                h.update(test_data)
                h.finalize() if hasattr(h, 'finalize') else h.digest()
            else:
                hash_func(test_data).digest()
        
        end_time = time.time()
        
        total_time = end_time - start_time
        throughput_mbps = (data_size * iterations) / (1024 * 1024 * total_time)
        
        return {
            'total_time': total_time,
            'avg_time_per_hash': total_time / iterations,
            'throughput_mbps': throughput_mbps
        }

# Demonstration functions
def demo_shake_functions():
    """Demonstrate SHAKE extendable-output functions"""
    print("=== SHAKE Extendable-Output Functions Demo ===")
    
    message = b"CryptoFlow SHAKE demonstration"
    
    # SHAKE-128
    shake128 = SHAKE128()
    shake128.update(message)
    
    # Generate different length outputs
    output_32 = shake128.finalize(32)
    print(f"SHAKE-128 (32 bytes): {output_32.hex()}")
    
    # Reset and generate longer output
    shake128.reset()
    shake128.update(message)
    output_64 = shake128.finalize(64)
    print(f"SHAKE-128 (64 bytes): {output_64[:32].hex()}...")
    
    # SHAKE-256
    shake256 = SHAKE256()
    shake256.update(message)
    output_256 = shake256.finalize(32)
    print(f"SHAKE-256 (32 bytes): {output_256.hex()}")
    
    print()

def demo_blake3():
    """Demonstrate BLAKE3 hash function"""
    print("=== BLAKE3 Hash Function Demo ===")
    
    message = b"CryptoFlow BLAKE3 demonstration with high performance hashing"
    
    # Standard BLAKE3
    blake3 = BLAKE3()
    blake3.update(message)
    digest = blake3.finalize()
    print(f"BLAKE3: {digest.hex()}")
    
    # BLAKE3 with different output lengths
    blake3_long = BLAKE3()
    blake3_long.update(message)
    long_digest = blake3_long.finalize(64)
    print(f"BLAKE3 (64 bytes): {long_digest.hex()}")
    
    # Keyed BLAKE3
    key = secrets.token_bytes(32)
    blake3_keyed = BLAKE3(key=key)
    blake3_keyed.update(message)
    keyed_digest = blake3_keyed.finalize()
    print(f"BLAKE3 (keyed): {keyed_digest.hex()}")
    
    print()

def demo_argon2():
    """Demonstrate Argon2 password hashing"""
    print("=== Argon2 Password Hashing Demo ===")
    
    password = b"super_secure_password_123"
    salt = secrets.token_bytes(16)
    
    # Argon2id (recommended variant)
    argon2id = Argon2(Argon2.ARGON2ID)
    
    start_time = time.time()
    hash_result = argon2id.hash(
        password=password,
        salt=salt,
        time_cost=3,
        memory_cost=1024,  # Simplified for demo
        parallelism=1,
        hash_length=32
    )
    hash_time = time.time() - start_time
    
    print(f"Password: {password.decode()}")
    print(f"Salt: {salt.hex()}")
    print(f"Argon2id hash: {hash_result.hex()}")
    print(f"Computation time: {hash_time:.3f} seconds")
    
    # Verify password (would be same hash)
    verify_hash = argon2id.hash(password, salt, 3, 1024, 1, 32)
    print(f"Password verification: {'✓' if hash_result == verify_hash else '✗'}")
    
    print()

def demo_post_quantum_hash():
    """Demonstrate post-quantum hash functions and signatures"""
    print("=== Post-Quantum Hash Functions Demo ===")
    
    # Post-quantum secure hash
    message = b"Post-quantum secure message"
    pq_hash = PostQuantumHash.post_quantum_secure_hash(message, 32)
    print(f"Post-quantum hash: {pq_hash.hex()}")
    
    # SPHINCS+ key generation (simplified)
    pk_sphincs, sk_sphincs = PostQuantumHash.sphincs_plus_keygen(128)
    print(f"SPHINCS+ public key: {pk_sphincs.hex()}")
    print(f"SPHINCS+ private key: {sk_sphincs[:16].hex()}...")
    
    # XMSS key generation
    pk_xmss, sk_xmss = PostQuantumHash.xmss_keygen(10)
    print(f"XMSS public key: {pk_xmss.hex()}")
    print(f"XMSS private key: {sk_xmss[:16].hex()}...")
    
    print()

def demo_merkle_tree():
    """Demonstrate Merkle tree operations"""
    print("=== Merkle Tree Demo ===")
    
    # Create Merkle tree
    merkle_tree = MerkleTree(hashlib.sha256)
    
    # Add some data
    data_items = [
        b"Transaction 1: Alice -> Bob (10 BTC)",
        b"Transaction 2: Bob -> Charlie (5 BTC)",
        b"Transaction 3: Charlie -> David (3 BTC)",
        b"Transaction 4: David -> Alice (1 BTC)"
    ]
    
    for data in data_items:
        merkle_tree.add_leaf(data)
    
    # Build tree and get root
    root = merkle_tree.get_root()
    print(f"Merkle root: {root.hex()}")
    
    # Generate proof for first transaction
    proof = merkle_tree.get_proof(0)
    print(f"Proof for transaction 0: {len(proof)} hashes")
    
    # Verify proof
    leaf_hash = hashlib.sha256(data_items[0]).digest()
    is_valid = MerkleTree.verify_proof(leaf_hash, proof, root)
    print(f"Proof verification: {'Valid' if is_valid else 'Invalid'}")
    
    print()

def demo_hash_benchmark():
    """Demonstrate hash function benchmarking"""
    print("=== Hash Function Benchmark ===")
    
    data_size = 1024 * 1024  # 1MB
    iterations = 50
    
    hash_functions = {
        'SHA-256': lambda: hashlib.sha256(),
        'SHA-3-256': lambda: hashlib.sha3_256(),
        'BLAKE2b': lambda: hashlib.blake2b(digest_size=32),
        'BLAKE3': lambda: BLAKE3(),
    }
    
    results = {}
    for name, hash_func in hash_functions.items():
        try:
            print(f"Benchmarking {name}...")
            results[name] = HashBenchmark.benchmark_hash_function(
                hash_func, data_size, iterations
            )
        except Exception as e:
            print(f"Error benchmarking {name}: {e}")
            continue
    
    # Display results
    print("\nBenchmark Results:")
    print(f"{'Algorithm':<12} {'Time (s)':<10} {'Throughput (MB/s)':<18}")
    print("-" * 45)
    
    for name, result in results.items():
        print(f"{name:<12} {result['total_time']:<10.3f} {result['throughput_mbps']:<18.2f}")
    
    print()

if __name__ == "__main__":
    print("CryptoFlow - Advanced Hash Functions Suite")
    print("=" * 50)
    print()
    
    demo_shake_functions()
    demo_blake3()
    demo_argon2()
    demo_post_quantum_hash()
    demo_merkle_tree()
    demo_hash_benchmark()