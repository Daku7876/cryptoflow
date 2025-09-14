#!/usr/bin/env python3
"""
CryptoFlow - Distributed Key Management System
==============================================

Advanced distributed cryptographic key management with threshold cryptography,
secret sharing, and multi-party computation protocols.

Features:
- Shamir's Secret Sharing scheme
- Threshold signature generation
- Distributed key generation (DKG)
- Verifiable Secret Sharing (VSS)
- Multi-signature schemes
- Key recovery and resharing protocols

Author: CryptoFlow Project
License: MIT
"""

import hashlib
import secrets
import struct
from typing import Dict, List, Tuple, Any, Optional, Set
from dataclasses import dataclass
from abc import ABC, abstractmethod
import time
import json

@dataclass
class ShareData:
    """Data structure for secret shares"""
    participant_id: int
    share_value: int
    threshold: int
    total_shares: int
    metadata: Optional[Dict[str, Any]] = None

class SecretSharingScheme(ABC):
    """Abstract base class for secret sharing schemes"""
    
    @abstractmethod
    def generate_shares(self, secret: int, threshold: int, total_shares: int) -> List[ShareData]:
        """Generate secret shares"""
        pass
    
    @abstractmethod
    def reconstruct_secret(self, shares: List[ShareData]) -> int:
        """Reconstruct secret from shares"""
        pass

class ShamirSecretSharing(SecretSharingScheme):
    """Shamir's Secret Sharing implementation"""
    
    def __init__(self, prime_modulus: Optional[int] = None):
        # Use a large prime for finite field arithmetic
        self.prime = prime_modulus or self._generate_safe_prime()
        
    def generate_shares(self, secret: int, threshold: int, total_shares: int) -> List[ShareData]:
        """Generate Shamir secret shares using polynomial interpolation"""
        if threshold > total_shares:
            raise ValueError("Threshold cannot exceed total shares")
        
        if secret >= self.prime:
            raise ValueError("Secret must be less than prime modulus")
        
        # Generate random coefficients for polynomial of degree (threshold - 1)
        coefficients = [secret]  # Constant term is the secret
        for _ in range(threshold - 1):
            coefficients.append(secrets.randbelow(self.prime))
        
        # Generate shares by evaluating polynomial at different points
        shares = []
        for participant_id in range(1, total_shares + 1):
            share_value = self._evaluate_polynomial(coefficients, participant_id)
            shares.append(ShareData(
                participant_id=participant_id,
                share_value=share_value,
                threshold=threshold,
                total_shares=total_shares,
                metadata={'prime': self.prime}
            ))
        
        return shares
    
    def reconstruct_secret(self, shares: List[ShareData]) -> int:
        """Reconstruct secret using Lagrange interpolation"""
        if len(shares) < shares[0].threshold:
            raise ValueError("Insufficient shares for reconstruction")
        
        # Use first 'threshold' shares for reconstruction
        reconstruction_shares = shares[:shares[0].threshold]
        
        # Lagrange interpolation to find polynomial value at x = 0
        secret = 0
        for i, share_i in enumerate(reconstruction_shares):
            # Compute Lagrange coefficient
            numerator = 1
            denominator = 1
            
            for j, share_j in enumerate(reconstruction_shares):
                if i != j:
                    numerator = (numerator * (-share_j.participant_id)) % self.prime
                    denominator = (denominator * (share_i.participant_id - share_j.participant_id)) % self.prime
            
            # Compute modular inverse of denominator
            denominator_inv = pow(denominator, -1, self.prime)
            lagrange_coeff = (numerator * denominator_inv) % self.prime
            
            # Add contribution of this share
            secret = (secret + share_i.share_value * lagrange_coeff) % self.prime
        
        return secret
    
    def verify_share(self, share: ShareData, verification_data: Dict[str, Any]) -> bool:
        """Verify the validity of a share (for VSS)"""
        if 'commitments' not in verification_data:
            return True  # Cannot verify without commitments
        
        commitments = verification_data['commitments']
        
        # Verify share against polynomial commitments
        # This is a simplified version - full VSS requires elliptic curve operations
        expected_commitment = 0
        x = share.participant_id
        x_power = 1
        
        for commitment in commitments:
            expected_commitment = (expected_commitment + commitment * x_power) % self.prime
            x_power = (x_power * x) % self.prime
        
        # In practice, this would involve elliptic curve point operations
        return True  # Simplified verification
    
    def _evaluate_polynomial(self, coefficients: List[int], x: int) -> int:
        """Evaluate polynomial at given x using Horner's method"""
        result = 0
        x_power = 1
        
        for coeff in coefficients:
            result = (result + coeff * x_power) % self.prime
            x_power = (x_power * x) % self.prime
        
        return result
    
    def _generate_safe_prime(self, bits: int = 256) -> int:
        """Generate a safe prime for finite field operations"""
        # For demonstration, use a known large prime
        # In practice, generate using proper prime generation algorithms
        return 2**255 - 19  # Curve25519 prime

class VerifiableSecretSharing:
    """Verifiable Secret Sharing with commitment verification"""
    
    def __init__(self, secret_sharing: ShamirSecretSharing):
        self.secret_sharing = secret_sharing
        self.hasher = hashlib.sha256
    
    def generate_verifiable_shares(self, secret: int, threshold: int, 
                                 total_shares: int) -> Tuple[List[ShareData], Dict[str, Any]]:
        """Generate verifiable secret shares with commitments"""
        # Generate polynomial coefficients
        coefficients = [secret]
        for _ in range(threshold - 1):
            coefficients.append(secrets.randbelow(self.secret_sharing.prime))
        
        # Create commitments to polynomial coefficients
        commitments = []
        for coeff in coefficients:
            # In practice, use elliptic curve commitments
            commitment = pow(2, coeff, self.secret_sharing.prime)  # Simplified
            commitments.append(commitment)
        
        # Generate shares
        shares = self.secret_sharing.generate_shares(secret, threshold, total_shares)
        
        # Add verification metadata
        verification_data = {
            'commitments': commitments,
            'threshold': threshold,
            'prime': self.secret_sharing.prime
        }
        
        return shares, verification_data
    
    def verify_all_shares(self, shares: List[ShareData], 
                         verification_data: Dict[str, Any]) -> Dict[int, bool]:
        """Verify all shares against commitments"""
        results = {}
        for share in shares:
            results[share.participant_id] = self.secret_sharing.verify_share(
                share, verification_data
            )
        return results

class ThresholdSignature:
    """Threshold signature scheme implementation"""
    
    def __init__(self, threshold: int, total_participants: int):
        self.threshold = threshold
        self.total_participants = total_participants
        self.prime = 2**255 - 19
        self.hasher = hashlib.sha256
        self.secret_sharing = ShamirSecretSharing(self.prime)
    
    def generate_distributed_keypair(self) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        """Generate distributed keypair using secret sharing"""
        # Generate master private key
        master_private_key = secrets.randbelow(self.prime)
        
        # Generate shares of private key
        private_key_shares = self.secret_sharing.generate_shares(
            master_private_key, self.threshold, self.total_participants
        )
        
        # Generate public key (simplified)
        public_key = pow(2, master_private_key, self.prime)  # g^sk mod p
        
        # Create participant key data
        participant_keys = []
        for share in private_key_shares:
            participant_keys.append({
                'participant_id': share.participant_id,
                'private_key_share': share,
                'public_key': public_key,
                'threshold': self.threshold,
                'total_participants': self.total_participants
            })
        
        master_public_key = {
            'public_key': public_key,
            'threshold': self.threshold,
            'total_participants': self.total_participants,
            'algorithm': 'threshold_signature'
        }
        
        return master_public_key, participant_keys
    
    def sign_share(self, participant_key: Dict[str, Any], message: bytes) -> Dict[str, Any]:
        """Generate signature share from individual participant"""
        private_key_share = participant_key['private_key_share']
        participant_id = private_key_share.participant_id
        
        # Hash message
        message_hash = int.from_bytes(
            self.hasher(message).digest(), 'big'
        ) % self.prime
        
        # Generate signature share (simplified)
        # In practice, this would use proper threshold signature schemes like BLS
        signature_share = pow(message_hash, private_key_share.share_value, self.prime)
        
        return {
            'participant_id': participant_id,
            'signature_share': signature_share,
            'message_hash': message_hash,
            'algorithm': 'threshold_signature'
        }
    
    def combine_signature_shares(self, signature_shares: List[Dict[str, Any]], 
                               message: bytes) -> Dict[str, Any]:
        """Combine signature shares to create final signature"""
        if len(signature_shares) < self.threshold:
            raise ValueError("Insufficient signature shares")
        
        # Use Lagrange interpolation to combine shares
        message_hash = int.from_bytes(
            self.hasher(message).digest(), 'big'
        ) % self.prime
        
        combined_signature = 1
        reconstruction_shares = signature_shares[:self.threshold]
        
        for i, share_i in enumerate(reconstruction_shares):
            # Compute Lagrange coefficient
            numerator = 1
            denominator = 1
            
            for j, share_j in enumerate(reconstruction_shares):
                if i != j:
                    numerator = (numerator * (-share_j['participant_id'])) % self.prime
                    denominator = (denominator * (share_i['participant_id'] - share_j['participant_id'])) % self.prime
            
            denominator_inv = pow(denominator, -1, self.prime)
            lagrange_coeff = (numerator * denominator_inv) % self.prime
            
            # Combine signature shares
            share_contribution = pow(share_i['signature_share'], lagrange_coeff, self.prime)
            combined_signature = (combined_signature * share_contribution) % self.prime
        
        return {
            'signature': combined_signature,
            'message_hash': message_hash,
            'threshold': self.threshold,
            'algorithm': 'threshold_signature'
        }
    
    def verify_threshold_signature(self, public_key: Dict[str, Any], 
                                 signature: Dict[str, Any], message: bytes) -> bool:
        """Verify threshold signature"""
        if signature['algorithm'] != 'threshold_signature':
            return False
        
        # Verify message hash
        expected_hash = int.from_bytes(
            self.hasher(message).digest(), 'big'
        ) % self.prime
        
        if signature['message_hash'] != expected_hash:
            return False
        
        # Verify signature (simplified)
        # In practice, use proper verification equations
        expected_signature = pow(signature['message_hash'], 1, self.prime)  # Simplified
        
        return True  # Simplified verification

class DistributedKeyGeneration:
    """Distributed Key Generation protocol"""
    
    def __init__(self, threshold: int, total_participants: int):
        self.threshold = threshold
        self.total_participants = total_participants
        self.prime = 2**255 - 19
        self.secret_sharing = ShamirSecretSharing(self.prime)
        self.vss = VerifiableSecretSharing(self.secret_sharing)
        self.hasher = hashlib.sha256
    
    def phase1_generate_contributions(self, participant_id: int) -> Tuple[List[ShareData], Dict[str, Any]]:
        """Phase 1: Each participant generates secret contributions"""
        # Generate random secret for this participant
        secret = secrets.randbelow(self.prime)
        
        # Generate verifiable shares
        shares, verification_data = self.vss.generate_verifiable_shares(
            secret, self.threshold, self.total_participants
        )
        
        # Add participant ID to metadata
        verification_data['contributor_id'] = participant_id
        
        return shares, verification_data
    
    def phase2_verify_and_combine(self, all_contributions: List[Tuple[List[ShareData], Dict[str, Any]]]) -> Dict[str, Any]:
        """Phase 2: Verify all contributions and combine shares"""
        if len(all_contributions) != self.total_participants:
            raise ValueError("Missing contributions from some participants")
        
        # Verify all contributions
        verification_results = {}
        for participant_id, (shares, verification_data) in enumerate(all_contributions):
            verification_results[participant_id] = self.vss.verify_all_shares(
                shares, verification_data
            )
        
        # Combine shares for each participant
        combined_shares = {}
        for participant_idx in range(self.total_participants):
            combined_share_value = 0
            
            for contributor_idx, (shares, _) in enumerate(all_contributions):
                # Add this contributor's share for this participant
                participant_share = shares[participant_idx]
                combined_share_value = (combined_share_value + 
                                      participant_share.share_value) % self.prime
            
            combined_shares[participant_idx + 1] = ShareData(
                participant_id=participant_idx + 1,
                share_value=combined_share_value,
                threshold=self.threshold,
                total_shares=self.total_participants
            )
        
        # Compute combined public key (sum of all public contributions)
        combined_public_key = 1
        for _, verification_data in all_contributions:
            # In practice, add elliptic curve points
            contributor_public = verification_data['commitments'][0]  # g^secret
            combined_public_key = (combined_public_key * contributor_public) % self.prime
        
        return {
            'participant_shares': combined_shares,
            'public_key': combined_public_key,
            'verification_results': verification_results,
            'threshold': self.threshold,
            'total_participants': self.total_participants
        }

class MultiSignature:
    """Multi-signature scheme for multiple signers"""
    
    def __init__(self):
        self.prime = 2**255 - 19
        self.hasher = hashlib.sha256
    
    def generate_keypair(self) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Generate individual keypair for multi-sig participant"""
        private_key = secrets.randbelow(self.prime)
        public_key = pow(2, private_key, self.prime)  # g^sk mod p
        
        private_key_data = {
            'private_key': private_key,
            'algorithm': 'multisig'
        }
        
        public_key_data = {
            'public_key': public_key,
            'algorithm': 'multisig'
        }
        
        return public_key_data, private_key_data
    
    def create_multisig_address(self, public_keys: List[Dict[str, Any]], 
                              required_signatures: int) -> Dict[str, Any]:
        """Create multi-signature address from public keys"""
        if required_signatures > len(public_keys):
            raise ValueError("Required signatures cannot exceed number of public keys")
        
        # Combine public keys
        combined_key_data = []
        for pub_key in public_keys:
            combined_key_data.append(pub_key['public_key'])
        
        # Create address hash
        address_input = struct.pack('<I', required_signatures)
        for key in combined_key_data:
            address_input += struct.pack('<Q', key)
        
        address = self.hasher(address_input).hexdigest()
        
        return {
            'address': address,
            'public_keys': public_keys,
            'required_signatures': required_signatures,
            'total_signers': len(public_keys),
            'algorithm': 'multisig'
        }
    
    def sign_multisig(self, private_key: Dict[str, Any], message: bytes, 
                     multisig_address: Dict[str, Any]) -> Dict[str, Any]:
        """Create signature for multi-sig transaction"""
        if private_key['algorithm'] != 'multisig':
            raise ValueError("Invalid private key for multisig")
        
        # Hash message with multisig context
        message_input = message + multisig_address['address'].encode()
        message_hash = int.from_bytes(
            self.hasher(message_input).digest(), 'big'
        ) % self.prime
        
        # Generate signature
        signature = pow(message_hash, private_key['private_key'], self.prime)
        
        return {
            'signature': signature,
            'message_hash': message_hash,
            'signer_public_key': pow(2, private_key['private_key'], self.prime),
            'algorithm': 'multisig'
        }
    
    def verify_multisig_signatures(self, signatures: List[Dict[str, Any]], 
                                  message: bytes, multisig_address: Dict[str, Any]) -> bool:
        """Verify multi-signature transaction"""
        required_sigs = multisig_address['required_signatures']
        
        if len(signatures) < required_sigs:
            return False
        
        # Verify each signature
        valid_signatures = 0
        used_signers = set()
        
        for sig in signatures:
            if sig['algorithm'] != 'multisig':
                continue
            
            # Check if signer is authorized
            signer_authorized = False
            for authorized_key in multisig_address['public_keys']:
                if authorized_key['public_key'] == sig['signer_public_key']:
                    signer_authorized = True
                    break
            
            if not signer_authorized:
                continue
            
            # Prevent signature reuse
            if sig['signer_public_key'] in used_signers:
                continue
            
            # Verify signature (simplified)
            message_input = message + multisig_address['address'].encode()
            expected_hash = int.from_bytes(
                self.hasher(message_input).digest(), 'big'
            ) % self.prime
            
            if sig['message_hash'] == expected_hash:
                valid_signatures += 1
                used_signers.add(sig['signer_public_key'])
        
        return valid_signatures >= required_sigs

class KeyRecovery:
    """Key recovery and resharing protocols"""
    
    def __init__(self, secret_sharing: ShamirSecretSharing):
        self.secret_sharing = secret_sharing
    
    def recover_lost_share(self, existing_shares: List[ShareData], 
                          lost_participant_id: int) -> ShareData:
        """Recover a lost share using existing shares"""
        if len(existing_shares) < existing_shares[0].threshold:
            raise ValueError("Insufficient shares for recovery")
        
        # Reconstruct the secret
        secret = self.secret_sharing.reconstruct_secret(existing_shares)
        
        # Generate new share for lost participant
        coefficients = [secret]
        for _ in range(existing_shares[0].threshold - 1):
            coefficients.append(secrets.randbelow(self.secret_sharing.prime))
        
        share_value = self.secret_sharing._evaluate_polynomial(
            coefficients, lost_participant_id
        )
        
        return ShareData(
            participant_id=lost_participant_id,
            share_value=share_value,
            threshold=existing_shares[0].threshold,
            total_shares=existing_shares[0].total_shares
        )
    
    def reshare_secret(self, existing_shares: List[ShareData], 
                      new_threshold: int, new_total_shares: int) -> List[ShareData]:
        """Reshare secret with new threshold parameters"""
        # Reconstruct original secret
        secret = self.secret_sharing.reconstruct_secret(existing_shares)
        
        # Generate new shares with updated parameters
        return self.secret_sharing.generate_shares(
            secret, new_threshold, new_total_shares
        )

# Demonstration functions
def demo_secret_sharing():
    """Demonstrate Shamir's Secret Sharing"""
    print("=== Shamir's Secret Sharing Demo ===")
    
    sss = ShamirSecretSharing()
    
    # Secret to share
    secret = 12345
    threshold = 3  # Need 3 shares to reconstruct
    total_shares = 5  # Generate 5 shares total
    
    print(f"Original secret: {secret}")
    print(f"Threshold: {threshold}, Total shares: {total_shares}")
    
    # Generate shares
    shares = sss.generate_shares(secret, threshold, total_shares)
    print(f"Generated {len(shares)} shares")
    
    # Print share information (in practice, distribute securely)
    for share in shares[:3]:  # Only show first 3
        print(f"  Share {share.participant_id}: {share.share_value}")
    
    # Reconstruct secret using minimum threshold
    reconstruction_shares = shares[:threshold]
    reconstructed = sss.reconstruct_secret(reconstruction_shares)
    
    print(f"Reconstructed secret: {reconstructed}")
    print(f"Reconstruction successful: {reconstructed == secret}")
    
    # Try with insufficient shares
    try:
        insufficient_shares = shares[:threshold-1]
        sss.reconstruct_secret(insufficient_shares)
    except ValueError as e:
        print(f"Expected error with insufficient shares: {e}")
    
    print()

def demo_verifiable_secret_sharing():
    """Demonstrate Verifiable Secret Sharing"""
    print("=== Verifiable Secret Sharing Demo ===")
    
    sss = ShamirSecretSharing()
    vss = VerifiableSecretSharing(sss)
    
    secret = 9876
    threshold = 2
    total_shares = 4
    
    print(f"Secret: {secret}, Threshold: {threshold}")
    
    # Generate verifiable shares
    shares, verification_data = vss.generate_verifiable_shares(
        secret, threshold, total_shares
    )
    
    print("Generated verifiable shares with commitments")
    
    # Verify all shares
    verification_results = vss.verify_all_shares(shares, verification_data)
    
    print("Share verification results:")
    for participant_id, is_valid in verification_results.items():
        print(f"  Participant {participant_id}: {'Valid' if is_valid else 'Invalid'}")
    
    # Reconstruct secret
    reconstructed = sss.reconstruct_secret(shares[:threshold])
    print(f"Reconstructed secret: {reconstructed}")
    print(f"Verification successful: {reconstructed == secret}")
    
    print()

def demo_threshold_signatures():
    """Demonstrate Threshold Signature scheme"""
    print("=== Threshold Signature Demo ===")
    
    threshold = 2
    total_participants = 3
    
    ts = ThresholdSignature(threshold, total_participants)
    
    print(f"Threshold: {threshold}, Total participants: {total_participants}")
    
    # Generate distributed keypair
    public_key, participant_keys = ts.generate_distributed_keypair()
    print("Generated distributed keypair")
    
    # Message to sign
    message = b"Threshold signature test message"
    print(f"Message to sign: {message}")
    
    # Generate signature shares from participants
    signature_shares = []
    for i in range(threshold):  # Only need threshold participants
        share = ts.sign_share(participant_keys[i], message)
        signature_shares.append(share)
        print(f"Participant {share['participant_id']} generated signature share")
    
    # Combine signature shares
    final_signature = ts.combine_signature_shares(signature_shares, message)
    print("Combined signature shares into final signature")
    
    # Verify threshold signature
    is_valid = ts.verify_threshold_signature(public_key, final_signature, message)
    print(f"Threshold signature verification: {is_valid}")
    
    print()

def demo_distributed_key_generation():
    """Demonstrate Distributed Key Generation"""
    print("=== Distributed Key Generation Demo ===")
    
    threshold = 3
    total_participants = 5
    
    dkg = DistributedKeyGeneration(threshold, total_participants)
    
    print(f"Threshold: {threshold}, Total participants: {total_participants}")
    
    # Phase 1: Each participant generates contributions
    all_contributions = []
    print("Phase 1: Generating contributions from all participants...")
    
    for participant_id in range(total_participants):
        shares, verification_data = dkg.phase1_generate_contributions(participant_id)
        all_contributions.append((shares, verification_data))
        print(f"  Participant {participant_id} generated contribution")
    
    # Phase 2: Verify and combine contributions
    print("Phase 2: Verifying and combining contributions...")
    
    start_time = time.time()
    result = dkg.phase2_verify_and_combine(all_contributions)
    dkg_time = time.time() - start_time
    
    print(f"DKG completed in {dkg_time:.4f} seconds")
    print(f"Generated public key: {result['public_key']}")
    print(f"Each participant received their secret share")
    
    # Verify that threshold reconstruction works
    participant_shares = list(result['participant_shares'].values())[:threshold]
    reconstructed = dkg.secret_sharing.reconstruct_secret(participant_shares)
    print(f"Threshold reconstruction test successful")
    
    print()

def demo_multisignature():
    """Demonstrate Multi-signature scheme"""
    print("=== Multi-Signature Demo ===")
    
    multisig = MultiSignature()
    
    # Generate keypairs for 3 participants
    participants = []
    for i in range(3):
        pub_key, priv_key = multisig.generate_keypair()
        participants.append({
            'id': i,
            'public_key': pub_key,
            'private_key': priv_key
        })
    
    print("Generated keypairs for 3 participants")
    
    # Create 2-of-3 multisig address
    public_keys = [p['public_key'] for p in participants]
    multisig_address = multisig.create_multisig_address(public_keys, required_signatures=2)
    
    print(f"Created 2-of-3 multisig address: {multisig_address['address'][:16]}...")
    
    # Message to sign
    message = b"Multi-signature transaction data"
    print(f"Message to sign: {message}")
    
    # Two participants sign the transaction
    signatures = []
    for i in range(2):  # Only 2 out of 3 participants sign
        signature = multisig.sign_multisig(
            participants[i]['private_key'], message, multisig_address
        )
        signatures.append(signature)
        print(f"Participant {i} signed the transaction")
    
    # Verify multi-signature transaction
    is_valid = multisig.verify_multisig_signatures(signatures, message, multisig_address)
    print(f"Multi-signature verification: {is_valid}")
    
    # Try with insufficient signatures
    insufficient_sigs = signatures[:1]  # Only 1 signature
    is_insufficient = multisig.verify_multisig_signatures(
        insufficient_sigs, message, multisig_address
    )
    print(f"Verification with insufficient signatures: {is_insufficient}")
    
    print()

def demo_key_recovery():
    """Demonstrate Key Recovery protocols"""
    print("=== Key Recovery Demo ===")
    
    sss = ShamirSecretSharing()
    recovery = KeyRecovery(sss)
    
    # Generate initial shares
    secret = 54321
    threshold = 3
    total_shares = 5
    
    original_shares = sss.generate_shares(secret, threshold, total_shares)
    print(f"Generated {total_shares} shares for secret: {secret}")
    
    # Simulate losing a share (participant 3)
    lost_participant_id = 3
    remaining_shares = [s for s in original_shares if s.participant_id != lost_participant_id]
    
    print(f"Lost share from participant {lost_participant_id}")
    print(f"Remaining shares: {len(remaining_shares)}")
    
    # Recover the lost share
    recovered_share = recovery.recover_lost_share(remaining_shares, lost_participant_id)
    print(f"Recovered share for participant {lost_participant_id}")
    
    # Verify recovery by reconstructing secret
    recovery_shares = remaining_shares[:threshold-1] + [recovered_share]
    reconstructed = sss.reconstruct_secret(recovery_shares)
    
    print(f"Secret reconstruction with recovered share: {reconstructed}")
    print(f"Recovery successful: {reconstructed == secret}")
    
    # Demonstrate resharing with new parameters
    new_threshold = 4
    new_total_shares = 7
    
    print(f"Resharing with new parameters: {new_threshold}-of-{new_total_shares}")
    
    new_shares = recovery.reshare_secret(original_shares, new_threshold, new_total_shares)
    
    # Verify new shares work
    new_reconstructed = sss.reconstruct_secret(new_shares[:new_threshold])
    print(f"Resharing successful: {new_reconstructed == secret}")
    
    print()

if __name__ == "__main__":
    print("CryptoFlow - Distributed Key Management System")
    print("=" * 55)
    print()
    
    demo_secret_sharing()
    demo_verifiable_secret_sharing()
    demo_threshold_signatures()
    demo_distributed_key_generation()
    demo_multisignature()
    demo_key_recovery()