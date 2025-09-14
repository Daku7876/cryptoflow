#!/usr/bin/env python3
"""
CryptoFlow - Homomorphic Encryption Module
==========================================

Advanced homomorphic encryption implementations for secure computation on encrypted data.
Supports both partially and fully homomorphic encryption schemes.

Features:
- Paillier cryptosystem (additively homomorphic)
- ElGamal variant (multiplicatively homomorphic) 
- Basic fully homomorphic encryption (FHE)
- Secure multi-party computation primitives
- Private information retrieval (PIR)
- Encrypted database operations

Author: CryptoFlow Project
License: MIT
"""

import secrets
import hashlib
import math
from typing import Dict, List, Tuple, Any, Optional, Union
from dataclasses import dataclass
from abc import ABC, abstractmethod
import time

def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """Extended Euclidean algorithm"""
    if a == 0:
        return b, 0, 1
    gcd, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = x1
    return gcd, x, y

def mod_inverse(a: int, m: int) -> int:
    """Compute modular inverse using extended GCD"""
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError("Modular inverse does not exist")
    return (x % m + m) % m

def is_prime(n: int, k: int = 5) -> bool:
    """Miller-Rabin primality test"""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r = 0
    d = n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Witness loop
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True

def generate_prime(bits: int) -> int:
    """Generate a prime number with specified bit length"""
    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << bits - 1) | 1  # Set MSB and LSB
        if is_prime(candidate):
            return candidate

@dataclass
class HomomorphicCiphertext:
    """Represents homomorphic ciphertext with operation history"""
    value: int
    public_key: Any
    operation_count: int = 0
    noise_level: int = 0
    metadata: Optional[Dict[str, Any]] = None

class HomomorphicEncryption(ABC):
    """Abstract base class for homomorphic encryption schemes"""
    
    @abstractmethod
    def generate_keypair(self, key_size: int) -> Tuple[Any, Any]:
        """Generate public and private key pair"""
        pass
    
    @abstractmethod
    def encrypt(self, public_key: Any, plaintext: int) -> HomomorphicCiphertext:
        """Encrypt plaintext to homomorphic ciphertext"""
        pass
    
    @abstractmethod
    def decrypt(self, private_key: Any, ciphertext: HomomorphicCiphertext) -> int:
        """Decrypt homomorphic ciphertext to plaintext"""
        pass
    
    @abstractmethod
    def add(self, ct1: HomomorphicCiphertext, ct2: HomomorphicCiphertext) -> HomomorphicCiphertext:
        """Homomorphic addition"""
        pass

class PaillierCryptosystem(HomomorphicEncryption):
    """Paillier cryptosystem - additively homomorphic encryption"""
    
    def generate_keypair(self, key_size: int = 1024) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate Paillier keypair"""
        # Generate two large primes
        p = generate_prime(key_size // 2)
        q = generate_prime(key_size // 2)
        
        n = p * q
        lambda_n = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)  # Carmichael function
        
        # Choose g = n + 1 for simplicity
        g = n + 1
        
        # Compute μ = (L(g^λ mod n²))^(-1) mod n
        # where L(x) = (x - 1) / n
        n_squared = n * n
        g_lambda = pow(g, lambda_n, n_squared)
        mu = mod_inverse((g_lambda - 1) // n, n)
        
        public_key = {
            'n': n,
            'g': g,
            'n_squared': n_squared,
            'algorithm': 'Paillier'
        }
        
        private_key = {
            'lambda': lambda_n,
            'mu': mu,
            'p': p,
            'q': q,
            'n': n,
            'algorithm': 'Paillier'
        }
        
        return public_key, private_key
    
    def encrypt(self, public_key: Dict[str, Any], plaintext: int) -> HomomorphicCiphertext:
        """Encrypt using Paillier encryption"""
        if public_key['algorithm'] != 'Paillier':
            raise ValueError("Invalid public key for Paillier encryption")
        
        n = public_key['n']
        g = public_key['g']
        n_squared = public_key['n_squared']
        
        # Ensure plaintext is in valid range
        if plaintext >= n:
            raise ValueError("Plaintext too large for key size")
        
        # Choose random r
        r = secrets.randbelow(n)
        while math.gcd(r, n) != 1:
            r = secrets.randbelow(n)
        
        # Ciphertext c = g^m * r^n mod n²
        c = (pow(g, plaintext, n_squared) * pow(r, n, n_squared)) % n_squared
        
        return HomomorphicCiphertext(
            value=c,
            public_key=public_key,
            metadata={'r': r, 'plaintext_size': plaintext.bit_length()}
        )
    
    def decrypt(self, private_key: Dict[str, Any], ciphertext: HomomorphicCiphertext) -> int:
        """Decrypt using Paillier decryption"""
        if private_key['algorithm'] != 'Paillier':
            raise ValueError("Invalid private key for Paillier decryption")
        
        c = ciphertext.value
        lambda_val = private_key['lambda']
        mu = private_key['mu']
        n = private_key['n']
        n_squared = n * n
        
        # m = L(c^λ mod n²) * μ mod n
        # where L(x) = (x - 1) / n
        c_lambda = pow(c, lambda_val, n_squared)
        l_value = (c_lambda - 1) // n
        plaintext = (l_value * mu) % n
        
        return plaintext
    
    def add(self, ct1: HomomorphicCiphertext, ct2: HomomorphicCiphertext) -> HomomorphicCiphertext:
        """Homomorphic addition: E(m1) * E(m2) = E(m1 + m2)"""
        if ct1.public_key != ct2.public_key:
            raise ValueError("Ciphertexts must use the same public key")
        
        n_squared = ct1.public_key['n_squared']
        result_value = (ct1.value * ct2.value) % n_squared
        
        return HomomorphicCiphertext(
            value=result_value,
            public_key=ct1.public_key,
            operation_count=ct1.operation_count + ct2.operation_count + 1,
            noise_level=max(ct1.noise_level, ct2.noise_level) + 1
        )
    
    def multiply_constant(self, ciphertext: HomomorphicCiphertext, constant: int) -> HomomorphicCiphertext:
        """Homomorphic multiplication by constant: E(m)^k = E(k*m)"""
        n_squared = ciphertext.public_key['n_squared']
        result_value = pow(ciphertext.value, constant, n_squared)
        
        return HomomorphicCiphertext(
            value=result_value,
            public_key=ciphertext.public_key,
            operation_count=ciphertext.operation_count + 1,
            noise_level=ciphertext.noise_level + constant.bit_length()
        )

class ElGamalHomomorphic(HomomorphicEncryption):
    """ElGamal variant - multiplicatively homomorphic encryption"""
    
    def __init__(self, prime_size: int = 1024):
        self.prime_size = prime_size
        self.p = self._generate_safe_prime()
        self.g = self._find_generator()
    
    def _generate_safe_prime(self) -> int:
        """Generate a safe prime p = 2q + 1"""
        while True:
            q = generate_prime(self.prime_size - 1)
            p = 2 * q + 1
            if is_prime(p):
                return p
    
    def _find_generator(self) -> int:
        """Find a generator for the multiplicative group"""
        for g in range(2, min(100, self.p)):
            if pow(g, (self.p - 1) // 2, self.p) != 1:
                return g
        return 2  # Fallback
    
    def generate_keypair(self, key_size: int = 1024) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate ElGamal keypair"""
        # Private key: random x
        x = secrets.randbelow(self.p - 1) + 1
        
        # Public key: y = g^x mod p
        y = pow(self.g, x, self.p)
        
        public_key = {
            'p': self.p,
            'g': self.g,
            'y': y,
            'algorithm': 'ElGamal'
        }
        
        private_key = {
            'x': x,
            'p': self.p,
            'algorithm': 'ElGamal'
        }
        
        return public_key, private_key
    
    def encrypt(self, public_key: Dict[str, Any], plaintext: int) -> HomomorphicCiphertext:
        """Encrypt using ElGamal encryption"""
        if public_key['algorithm'] != 'ElGamal':
            raise ValueError("Invalid public key for ElGamal encryption")
        
        p = public_key['p']
        g = public_key['g']
        y = public_key['y']
        
        # Random k
        k = secrets.randbelow(p - 1) + 1
        
        # Ciphertext (c1, c2) = (g^k mod p, m * y^k mod p)
        c1 = pow(g, k, p)
        c2 = (plaintext * pow(y, k, p)) % p
        
        return HomomorphicCiphertext(
            value=(c1, c2),
            public_key=public_key,
            metadata={'k': k}
        )
    
    def decrypt(self, private_key: Dict[str, Any], ciphertext: HomomorphicCiphertext) -> int:
        """Decrypt using ElGamal decryption"""
        if private_key['algorithm'] != 'ElGamal':
            raise ValueError("Invalid private key for ElGamal decryption")
        
        x = private_key['x']
        p = private_key['p']
        c1, c2 = ciphertext.value
        
        # m = c2 * (c1^x)^(-1) mod p
        s = pow(c1, x, p)
        s_inv = mod_inverse(s, p)
        plaintext = (c2 * s_inv) % p
        
        return plaintext
    
    def add(self, ct1: HomomorphicCiphertext, ct2: HomomorphicCiphertext) -> HomomorphicCiphertext:
        """Homomorphic multiplication: E(m1) * E(m2) = E(m1 * m2)"""
        if ct1.public_key != ct2.public_key:
            raise ValueError("Ciphertexts must use the same public key")
        
        p = ct1.public_key['p']
        c1_1, c2_1 = ct1.value
        c1_2, c2_2 = ct2.value
        
        # Component-wise multiplication
        result_c1 = (c1_1 * c1_2) % p
        result_c2 = (c2_1 * c2_2) % p
        
        return HomomorphicCiphertext(
            value=(result_c1, result_c2),
            public_key=ct1.public_key,
            operation_count=ct1.operation_count + ct2.operation_count + 1,
            noise_level=max(ct1.noise_level, ct2.noise_level) + 1
        )

class SimpleFHE:
    """Simplified Fully Homomorphic Encryption (educational implementation)"""
    
    def __init__(self, security_parameter: int = 128):
        self.security_param = security_parameter
        self.noise_bound = 2 ** 20  # Noise management
        
    def generate_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate FHE keypair with noise parameters"""
        # Generate secret key - random binary vector
        secret_key = [secrets.randbits(1) for _ in range(self.security_param)]
        
        # Generate public key - LWE-style
        public_key_matrix = []
        error_vector = []
        
        for _ in range(self.security_param * 2):
            # Random vector a
            a = [secrets.randbits(8) for _ in range(self.security_param)]
            
            # Small error
            e = secrets.randbelow(8) - 4  # Small error in [-4, 4]
            error_vector.append(e)
            
            # b = <a, s> + e (mod q)
            b = sum(a[i] * secret_key[i] for i in range(self.security_param)) + e
            
            public_key_matrix.append((a, b))
        
        public_key = {
            'matrix': public_key_matrix,
            'security_param': self.security_param,
            'algorithm': 'SimpleFHE'
        }
        
        private_key = {
            'secret_key': secret_key,
            'security_param': self.security_param,
            'algorithm': 'SimpleFHE'
        }
        
        return public_key, private_key
    
    def encrypt_bit(self, public_key: Dict[str, Any], bit: int) -> HomomorphicCiphertext:
        """Encrypt a single bit"""
        if bit not in [0, 1]:
            raise ValueError("Can only encrypt bits (0 or 1)")
        
        matrix = public_key['matrix']
        
        # Select random subset of public key elements
        subset_size = len(matrix) // 2
        selected_indices = secrets.SystemRandom().sample(range(len(matrix)), subset_size)
        
        # Sum selected elements and add message
        a_sum = [0] * self.security_param
        b_sum = 0
        
        for idx in selected_indices:
            a, b = matrix[idx]
            for i in range(self.security_param):
                a_sum[i] += a[i]
            b_sum += b
        
        # Add message to b component
        b_sum += bit
        
        return HomomorphicCiphertext(
            value=(a_sum, b_sum),
            public_key=public_key,
            noise_level=subset_size
        )
    
    def decrypt_bit(self, private_key: Dict[str, Any], ciphertext: HomomorphicCiphertext) -> int:
        """Decrypt a single bit"""
        secret_key = private_key['secret_key']
        a, b = ciphertext.value
        
        # Compute <a, s>
        inner_product = sum(a[i] * secret_key[i] for i in range(self.security_param))
        
        # Recover message: m = b - <a, s> (mod 2)
        message = (b - inner_product) % 2
        
        return message
    
    def add_bits(self, ct1: HomomorphicCiphertext, ct2: HomomorphicCiphertext) -> HomomorphicCiphertext:
        """Homomorphic XOR (addition in GF(2))"""
        a1, b1 = ct1.value
        a2, b2 = ct2.value
        
        # Component-wise addition
        result_a = [a1[i] + a2[i] for i in range(len(a1))]
        result_b = b1 + b2
        
        return HomomorphicCiphertext(
            value=(result_a, result_b),
            public_key=ct1.public_key,
            operation_count=ct1.operation_count + ct2.operation_count + 1,
            noise_level=ct1.noise_level + ct2.noise_level
        )
    
    def multiply_bits(self, ct1: HomomorphicCiphertext, ct2: HomomorphicCiphertext) -> HomomorphicCiphertext:
        """Homomorphic AND (multiplication in GF(2))"""
        # This is a simplified version - real FHE multiplication is much more complex
        a1, b1 = ct1.value
        a2, b2 = ct2.value
        
        # Tensor product approximation
        result_a = []
        for i in range(len(a1)):
            for j in range(len(a2)):
                result_a.append(a1[i] * a2[j])
        
        result_b = b1 * b2
        
        # Truncate to original size (this is where key switching would happen in real FHE)
        result_a = result_a[:len(a1)]
        
        return HomomorphicCiphertext(
            value=(result_a, result_b),
            public_key=ct1.public_key,
            operation_count=ct1.operation_count + ct2.operation_count + 1,
            noise_level=ct1.noise_level * ct2.noise_level + 100  # Noise grows significantly
        )

class SecureMultiPartyComputation:
    """Secure Multi-Party Computation using homomorphic encryption"""
    
    def __init__(self, he_scheme: HomomorphicEncryption):
        self.he_scheme = he_scheme
        
    def private_set_intersection(self, set1: List[int], set2: List[int], 
                               public_key: Dict[str, Any]) -> List[HomomorphicCiphertext]:
        """Compute private set intersection homomorphically"""
        # Represent sets as polynomials
        poly1_coeffs = self._set_to_polynomial(set1)
        poly2_coeffs = self._set_to_polynomial(set2)
        
        # Encrypt polynomial coefficients
        encrypted_poly1 = [self.he_scheme.encrypt(public_key, coeff) for coeff in poly1_coeffs]
        encrypted_poly2 = [self.he_scheme.encrypt(public_key, coeff) for coeff in poly2_coeffs]
        
        # Multiply polynomials homomorphically (simplified)
        result_coeffs = []
        for i in range(min(len(encrypted_poly1), len(encrypted_poly2))):
            if isinstance(self.he_scheme, PaillierCryptosystem):
                # Paillier doesn't support direct multiplication, so this is a placeholder
                result_coeffs.append(encrypted_poly1[i])  # Simplified
            else:
                result_coeffs.append(self.he_scheme.add(encrypted_poly1[i], encrypted_poly2[i]))
        
        return result_coeffs
    
    def _set_to_polynomial(self, elements: List[int]) -> List[int]:
        """Convert set to polynomial coefficients (simplified representation)"""
        # In practice, this would use a more sophisticated polynomial representation
        coeffs = [0] * (max(elements, default=0) + 1) if elements else [0]
        for elem in elements:
            coeffs[elem] = 1
        return coeffs
    
    def private_sum(self, values: List[int], public_key: Dict[str, Any]) -> HomomorphicCiphertext:
        """Compute sum of encrypted values"""
        if not values:
            return self.he_scheme.encrypt(public_key, 0)
        
        encrypted_values = [self.he_scheme.encrypt(public_key, val) for val in values]
        result = encrypted_values[0]
        
        for i in range(1, len(encrypted_values)):
            result = self.he_scheme.add(result, encrypted_values[i])
        
        return result
    
    def private_average(self, values: List[int], public_key: Dict[str, Any]) -> Tuple[HomomorphicCiphertext, int]:
        """Compute encrypted sum and return count for average calculation"""
        encrypted_sum = self.private_sum(values, public_key)
        return encrypted_sum, len(values)

class PrivateInformationRetrieval:
    """Private Information Retrieval using homomorphic encryption"""
    
    def __init__(self, he_scheme: HomomorphicEncryption):
        self.he_scheme = he_scheme
        
    def pir_query(self, database: List[int], query_index: int, 
                  public_key: Dict[str, Any]) -> HomomorphicCiphertext:
        """Perform PIR query on encrypted database"""
        # Create selection vector (1 at query_index, 0 elsewhere)
        selection_vector = [0] * len(database)
        selection_vector[query_index] = 1
        
        # Encrypt selection vector
        encrypted_selection = [self.he_scheme.encrypt(public_key, bit) for bit in selection_vector]
        
        # Compute dot product homomorphically
        result = self.he_scheme.encrypt(public_key, 0)  # Start with encrypted 0
        
        for i, db_value in enumerate(database):
            if isinstance(self.he_scheme, PaillierCryptosystem):
                # Multiply by constant (database value)
                term = self.he_scheme.multiply_constant(encrypted_selection[i], db_value)
                result = self.he_scheme.add(result, term)
        
        return result

# Demonstration functions
def demo_paillier_homomorphic():
    """Demonstrate Paillier homomorphic encryption"""
    print("=== Paillier Homomorphic Encryption Demo ===")
    
    paillier = PaillierCryptosystem()
    
    # Generate keypair
    start_time = time.time()
    public_key, private_key = paillier.generate_keypair(512)  # Smaller key for demo
    keygen_time = time.time() - start_time
    
    print(f"Key generation time: {keygen_time:.3f} seconds")
    print(f"Modulus size: {public_key['n'].bit_length()} bits")
    
    # Test homomorphic addition
    m1, m2 = 15, 25
    print(f"Plaintexts: m1={m1}, m2={m2}")
    
    # Encrypt both values
    ct1 = paillier.encrypt(public_key, m1)
    ct2 = paillier.encrypt(public_key, m2)
    print("Encrypted both values")
    
    # Homomorphic addition
    ct_sum = paillier.add(ct1, ct2)
    print("Performed homomorphic addition")
    
    # Decrypt result
    result = paillier.decrypt(private_key, ct_sum)
    expected = m1 + m2
    
    print(f"Decrypted sum: {result}")
    print(f"Expected sum: {expected}")
    print(f"Homomorphic addition correct: {result == expected}")
    
    # Test scalar multiplication
    scalar = 3
    ct_scaled = paillier.multiply_constant(ct1, scalar)
    scaled_result = paillier.decrypt(private_key, ct_scaled)
    expected_scaled = m1 * scalar
    
    print(f"Scalar multiplication: {scalar} * {m1} = {scaled_result}")
    print(f"Expected: {expected_scaled}")
    print(f"Scalar multiplication correct: {scaled_result == expected_scaled}")
    
    print()

def demo_elgamal_homomorphic():
    """Demonstrate ElGamal homomorphic encryption"""
    print("=== ElGamal Multiplicative Homomorphic Encryption Demo ===")
    
    elgamal = ElGamalHomomorphic(prime_size=256)  # Smaller for demo
    
    # Generate keypair
    public_key, private_key = elgamal.generate_keypair()
    print(f"Generated ElGamal keypair with {public_key['p'].bit_length()}-bit modulus")
    
    # Test homomorphic multiplication
    m1, m2 = 7, 11
    print(f"Plaintexts: m1={m1}, m2={m2}")
    
    # Encrypt both values
    ct1 = elgamal.encrypt(public_key, m1)
    ct2 = elgamal.encrypt(public_key, m2)
    print("Encrypted both values")
    
    # Homomorphic multiplication (called "add" in our interface)
    ct_product = elgamal.add(ct1, ct2)
    print("Performed homomorphic multiplication")
    
    # Decrypt result
    result = elgamal.decrypt(private_key, ct_product)
    expected = (m1 * m2) % public_key['p']
    
    print(f"Decrypted product: {result}")
    print(f"Expected product: {expected}")
    print(f"Homomorphic multiplication correct: {result == expected}")
    
    print()

def demo_simple_fhe():
    """Demonstrate simplified FHE operations"""
    print("=== Simplified Fully Homomorphic Encryption Demo ===")
    
    fhe = SimpleFHE(security_parameter=32)  # Small for demo
    
    # Generate keypair
    public_key, private_key = fhe.generate_keypair()
    print("Generated FHE keypair")
    
    # Encrypt bits
    bit1, bit2 = 1, 0
    ct1 = fhe.encrypt_bit(public_key, bit1)
    ct2 = fhe.encrypt_bit(public_key, bit2)
    print(f"Encrypted bits: {bit1}, {bit2}")
    
    # Test homomorphic XOR (addition)
    ct_xor = fhe.add_bits(ct1, ct2)
    xor_result = fhe.decrypt_bit(private_key, ct_xor)
    expected_xor = bit1 ^ bit2
    
    print(f"Homomorphic XOR: {bit1} ⊕ {bit2} = {xor_result}")
    print(f"Expected: {expected_xor}")
    print(f"XOR correct: {xor_result == expected_xor}")
    
    # Test homomorphic AND (multiplication)
    ct_and = fhe.multiply_bits(ct1, ct2)
    and_result = fhe.decrypt_bit(private_key, ct_and)
    expected_and = bit1 & bit2
    
    print(f"Homomorphic AND: {bit1} ∧ {bit2} = {and_result}")
    print(f"Expected: {expected_and}")
    print(f"AND correct: {and_result == expected_and}")
    print(f"Noise level after multiplication: {ct_and.noise_level}")
    
    print()

def demo_secure_multiparty_computation():
    """Demonstrate secure multi-party computation"""
    print("=== Secure Multi-Party Computation Demo ===")
    
    paillier = PaillierCryptosystem()
    smc = SecureMultiPartyComputation(paillier)
    
    # Generate keypair
    public_key, private_key = paillier.generate_keypair(512)
    print("Generated keypair for SMC")
    
    # Simulate multiple parties with private values
    party_values = [10, 20, 30, 40, 50]
    print(f"Party values: {party_values}")
    
    # Compute private sum
    encrypted_sum = smc.private_sum(party_values, public_key)
    decrypted_sum = paillier.decrypt(private_key, encrypted_sum)
    expected_sum = sum(party_values)
    
    print(f"Private sum result: {decrypted_sum}")
    print(f"Expected sum: {expected_sum}")
    print(f"Private sum correct: {decrypted_sum == expected_sum}")
    
    # Compute average
    encrypted_sum, count = smc.private_average(party_values, public_key)
    sum_result = paillier.decrypt(private_key, encrypted_sum)
    average = sum_result / count
    expected_average = sum(party_values) / len(party_values)
    
    print(f"Private average: {average}")
    print(f"Expected average: {expected_average}")
    print(f"Private average correct: {abs(average - expected_average) < 0.001}")
    
    print()

def demo_private_information_retrieval():
    """Demonstrate Private Information Retrieval"""
    print("=== Private Information Retrieval Demo ===")
    
    paillier = PaillierCryptosystem()
    pir = PrivateInformationRetrieval(paillier)
    
    # Generate keypair
    public_key, private_key = paillier.generate_keypair(512)
    print("Generated keypair for PIR")
    
    # Create database
    database = [100, 200, 300, 400, 500]
    query_index = 2  # Want to retrieve database[2] = 300
    
    print(f"Database: {database}")
    print(f"Querying index {query_index} (value should be {database[query_index]})")
    
    # Perform PIR query
    encrypted_result = pir.pir_query(database, query_index, public_key)
    decrypted_result = paillier.decrypt(private_key, encrypted_result)
    
    print(f"PIR result: {decrypted_result}")
    print(f"Expected: {database[query_index]}")
    print(f"PIR query correct: {decrypted_result == database[query_index]}")
    
    print()

if __name__ == "__main__":
    print("CryptoFlow - Homomorphic Encryption Suite")
    print("=" * 50)
    print()
    
    demo_paillier_homomorphic()
    demo_elgamal_homomorphic()
    demo_simple_fhe()
    demo_secure_multiparty_computation()
    demo_private_information_retrieval()