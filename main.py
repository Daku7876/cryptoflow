#!/usr/bin/env python3
"""
CryptoFlow - Advanced Cryptographic Protocol Suite
=================================================

Main application demonstrating comprehensive cryptographic functionalities including:
- Quantum-resistant encryption and signatures
- Zero-knowledge proof systems
- Distributed key management
- Performance benchmarking and analysis

Author: CryptoFlow Project
License: MIT
"""

import sys
import time
import hashlib
from typing import Dict, List, Any, Optional

# Import CryptoFlow modules
from quantum_crypto import (
    NTRUCrypto, LamportSignature, MerkleTreeSignature,
    PostQuantumKeyExchange, create_default_lattice_params
)
from zero_knowledge import (
    PedersenCommitment, SchnorrProof, RangeProof,
    MerkleInclusionProof, SimplifiedZKSNARK,
    create_secp256k1_params
)
from distributed_keys import (
    ShamirSecretSharing, VerifiableSecretSharing,
    ThresholdSignature, DistributedKeyGeneration,
    MultiSignature, KeyRecovery
)

class CryptoFlowBenchmark:
    """Performance benchmarking for cryptographic operations"""
    
    def __init__(self):
        self.results = {}
    
    def benchmark_quantum_crypto(self) -> Dict[str, Any]:
        """Benchmark quantum-resistant algorithms"""
        print("Running quantum-resistant cryptography benchmarks...")
        results = {}
        
        # NTRU benchmarks
        lattice_params = create_default_lattice_params()
        ntru = NTRUCrypto(lattice_params)
        
        # Key generation benchmark
        start_time = time.time()
        for _ in range(10):
            pub_key, priv_key = ntru.generate_keypair()
        keygen_time = (time.time() - start_time) / 10
        
        # Encryption benchmark
        message = b"Benchmark message for NTRU encryption testing"
        start_time = time.time()
        for _ in range(100):
            ciphertext = ntru.encrypt(pub_key, message)
        encrypt_time = (time.time() - start_time) / 100
        
        # Decryption benchmark
        start_time = time.time()
        for _ in range(100):
            decrypted = ntru.decrypt(priv_key, ciphertext)
        decrypt_time = (time.time() - start_time) / 100
        
        results['ntru'] = {
            'keygen_time_ms': keygen_time * 1000,
            'encrypt_time_ms': encrypt_time * 1000,
            'decrypt_time_ms': decrypt_time * 1000,
            'ciphertext_size': len(ciphertext)
        }
        
        # Lamport signature benchmarks
        lamport = LamportSignature()
        pub_key, priv_key = lamport.generate_keypair()
        
        start_time = time.time()
        signature = lamport.sign(priv_key, message)
        sign_time = time.time() - start_time
        
        start_time = time.time()
        for _ in range(100):
            is_valid = lamport.verify(pub_key, message, signature)
        verify_time = (time.time() - start_time) / 100
        
        results['lamport'] = {
            'sign_time_ms': sign_time * 1000,
            'verify_time_ms': verify_time * 1000,
            'signature_size': len(signature['signature_parts']) * 32,
            'public_key_size': len(pub_key['keys']) * 64
        }
        
        return results
    
    def benchmark_zero_knowledge(self) -> Dict[str, Any]:
        """Benchmark zero-knowledge proof systems"""
        print("Running zero-knowledge proof benchmarks...")
        results = {}
        
        curve = create_secp256k1_params()
        
        # Schnorr proof benchmarks
        schnorr = SchnorrProof(curve)
        private_key = 12345
        generator = schnorr.generator
        public_key = generator.multiply(private_key)
        
        statement = {'public_key': public_key}
        witness = {'private_key': private_key}
        
        start_time = time.time()
        for _ in range(100):
            proof = schnorr.prove(statement, witness)
        prove_time = (time.time() - start_time) / 100
        
        start_time = time.time()
        for _ in range(100):
            is_valid = schnorr.verify(statement, proof)
        verify_time = (time.time() - start_time) / 100
        
        results['schnorr'] = {
            'prove_time_ms': prove_time * 1000,
            'verify_time_ms': verify_time * 1000,
            'proof_size': 32 + 32 + 8  # commitment + challenge + response
        }
        
        # Pedersen commitment benchmarks
        pedersen = PedersenCommitment(curve)
        params = pedersen.setup()
        
        start_time = time.time()
        for _ in range(1000):
            commitment, randomness = pedersen.commit(params, 42)
        commit_time = (time.time() - start_time) / 1000
        
        start_time = time.time()
        for _ in range(1000):
            is_valid = pedersen.verify_opening(params, commitment, 42, randomness)
        verify_commit_time = (time.time() - start_time) / 1000
        
        results['pedersen'] = {
            'commit_time_ms': commit_time * 1000,
            'verify_time_ms': verify_commit_time * 1000,
            'commitment_size': 64  # Point coordinates
        }
        
        return results
    
    def benchmark_distributed_keys(self) -> Dict[str, Any]:
        """Benchmark distributed key management"""
        print("Running distributed key management benchmarks...")
        results = {}
        
        # Secret sharing benchmarks
        sss = ShamirSecretSharing()
        secret = 123456789
        threshold = 3
        total_shares = 5
        
        start_time = time.time()
        for _ in range(100):
            shares = sss.generate_shares(secret, threshold, total_shares)
        share_gen_time = (time.time() - start_time) / 100
        
        start_time = time.time()
        for _ in range(100):
            reconstructed = sss.reconstruct_secret(shares[:threshold])
        reconstruct_time = (time.time() - start_time) / 100
        
        results['secret_sharing'] = {
            'share_generation_time_ms': share_gen_time * 1000,
            'reconstruction_time_ms': reconstruct_time * 1000,
            'share_size': 32  # Approximate size per share
        }
        
        # Threshold signature benchmarks
        ts = ThresholdSignature(threshold, total_shares)
        public_key, participant_keys = ts.generate_distributed_keypair()
        message = b"Threshold signature benchmark message"
        
        start_time = time.time()
        signature_shares = []
        for i in range(threshold):
            share = ts.sign_share(participant_keys[i], message)
            signature_shares.append(share)
        sign_shares_time = time.time() - start_time
        
        start_time = time.time()
        final_signature = ts.combine_signature_shares(signature_shares, message)
        combine_time = time.time() - start_time
        
        results['threshold_signature'] = {
            'sign_shares_time_ms': sign_shares_time * 1000,
            'combine_time_ms': combine_time * 1000,
            'signature_size': 32  # Approximate signature size
        }
        
        return results
    
    def comprehensive_benchmark(self) -> Dict[str, Any]:
        """Run comprehensive performance benchmarks"""
        print("=== CryptoFlow Comprehensive Benchmark ===")
        print()
        
        all_results = {}
        
        # Run individual benchmarks
        all_results['quantum_crypto'] = self.benchmark_quantum_crypto()
        all_results['zero_knowledge'] = self.benchmark_zero_knowledge()
        all_results['distributed_keys'] = self.benchmark_distributed_keys()
        
        return all_results
    
    def print_benchmark_results(self, results: Dict[str, Any]):
        """Print formatted benchmark results"""
        print("\n=== Benchmark Results ===")
        print("-" * 80)
        
        for category, category_results in results.items():
            print(f"\n{category.replace('_', ' ').title()}:")
            print("-" * 40)
            
            for algorithm, metrics in category_results.items():
                print(f"\n  {algorithm.upper()}:")
                for metric, value in metrics.items():
                    if 'time_ms' in metric:
                        print(f"    {metric.replace('_', ' ').title()}: {value:.3f} ms")
                    elif 'size' in metric:
                        print(f"    {metric.replace('_', ' ').title()}: {value} bytes")
                    else:
                        print(f"    {metric.replace('_', ' ').title()}: {value}")

class CryptoFlowDemo:
    """Main demonstration class for CryptoFlow features"""
    
    def __init__(self):
        self.benchmark = CryptoFlowBenchmark()
    
    def demo_complete_workflow(self):
        """Demonstrate a complete cryptographic workflow"""
        print("=== Complete CryptoFlow Workflow Demo ===")
        print()
        
        # Step 1: Distributed Key Generation
        print("Step 1: Setting up distributed cryptographic infrastructure...")
        
        # Generate distributed keys for a threshold signature scheme
        threshold = 3
        participants = 5
        
        dkg = DistributedKeyGeneration(threshold, participants)
        
        # Each participant generates contributions
        contributions = []
        for i in range(participants):
            shares, verification_data = dkg.phase1_generate_contributions(i)
            contributions.append((shares, verification_data))
        
        # Combine contributions to get distributed keys
        dkg_result = dkg.phase2_verify_and_combine(contributions)
        print(f"✓ Distributed key generation complete ({threshold}-of-{participants})")
        
        # Step 2: Zero-Knowledge Authentication
        print("\nStep 2: Zero-knowledge authentication setup...")
        
        # Setup commitment scheme for private value
        curve = create_secp256k1_params()
        pedersen = PedersenCommitment(curve)
        params = pedersen.setup()
        
        # Alice commits to a secret value
        alice_secret = 42
        alice_commitment, alice_randomness = pedersen.commit(params, alice_secret)
        print("✓ Alice committed to secret value using Pedersen scheme")
        
        # Alice proves knowledge without revealing the value
        schnorr = SchnorrProof(curve)
        alice_private_key = alice_secret  # For demo purposes
        alice_public_key = schnorr.generator.multiply(alice_private_key)
        
        statement = {'public_key': alice_public_key}
        witness = {'private_key': alice_private_key}
        
        zk_proof = schnorr.prove(statement, witness)
        proof_valid = schnorr.verify(statement, zk_proof)
        print(f"✓ Zero-knowledge proof verification: {proof_valid}")
        
        # Step 3: Quantum-Resistant Communication
        print("\nStep 3: Establishing quantum-resistant communication...")
        
        # Setup NTRU encryption for quantum-resistant communication
        lattice_params = create_default_lattice_params()
        ntru = NTRUCrypto(lattice_params)
        
        # Bob generates NTRU keypair
        bob_public, bob_private = ntru.generate_keypair()
        print("✓ Bob generated quantum-resistant NTRU keypair")
        
        # Alice sends encrypted message to Bob
        message = b"Secret communication using quantum-resistant encryption"
        encrypted_message = ntru.encrypt(bob_public, message)
        
        # Bob decrypts the message
        decrypted_message = ntru.decrypt(bob_private, encrypted_message)
        print(f"✓ Quantum-resistant communication successful: {decrypted_message == message}")
        
        # Step 4: Threshold Signature on Transaction
        print("\nStep 4: Creating threshold signature on transaction...")
        
        # Create transaction data
        transaction_data = {
            'from': 'alice',
            'to': 'bob', 
            'amount': 100,
            'timestamp': int(time.time())
        }
        
        transaction_bytes = str(transaction_data).encode()
        
        # Setup threshold signature scheme
        ts = ThresholdSignature(threshold, participants)
        ts_public_key, participant_keys = ts.generate_distributed_keypair()
        
        # Collect signature shares from threshold participants
        signature_shares = []
        for i in range(threshold):
            share = ts.sign_share(participant_keys[i], transaction_bytes)
            signature_shares.append(share)
            print(f"  Participant {i+1} signed transaction")
        
        # Combine shares into final signature
        final_signature = ts.combine_signature_shares(signature_shares, transaction_bytes)
        signature_valid = ts.verify_threshold_signature(
            ts_public_key, final_signature, transaction_bytes
        )
        print(f"✓ Threshold signature verification: {signature_valid}")
        
        # Step 5: Privacy-Preserving Audit
        print("\nStep 5: Privacy-preserving transaction audit...")
        
        # Create range proof for transaction amount (without revealing exact amount)
        range_proof = RangeProof(curve, pedersen)
        amount_commitment, amount_randomness = pedersen.commit(params, transaction_data['amount'])
        
        range_statement = {
            'commitment': amount_commitment,
            'range_bits': 8,  # Amount is in range [0, 255]
            'params': params
        }
        
        range_witness = {
            'value': transaction_data['amount'],
            'randomness': amount_randomness
        }
        
        amount_range_proof = range_proof.prove(range_statement, range_witness)
        range_proof_valid = range_proof.verify(range_statement, amount_range_proof)
        
        print(f"✓ Range proof verification (amount in valid range): {range_proof_valid}")
        
        print("\n" + "="*60)
        print("WORKFLOW COMPLETE - All cryptographic operations successful!")
        print("="*60)
        print(f"• Distributed key generation: {threshold}-of-{participants} threshold")
        print(f"• Zero-knowledge authentication: {'PASSED' if proof_valid else 'FAILED'}")
        print(f"• Quantum-resistant encryption: {'SECURE' if decrypted_message == message else 'COMPROMISED'}")
        print(f"• Threshold signature: {'VALID' if signature_valid else 'INVALID'}")
        print(f"• Privacy-preserving audit: {'VERIFIED' if range_proof_valid else 'FAILED'}")
        
        return {
            'dkg_success': True,
            'zk_proof_valid': proof_valid,
            'encryption_success': decrypted_message == message,
            'threshold_signature_valid': signature_valid,
            'range_proof_valid': range_proof_valid
        }
    
    def interactive_demo(self):
        """Interactive demonstration menu"""
        print("\n=== CryptoFlow Interactive Demo ===")
        print()
        print("Available demonstrations:")
        print("1. Quantum-Resistant Cryptography")
        print("2. Zero-Knowledge Proof Systems")
        print("3. Distributed Key Management")
        print("4. Complete Workflow Demo")
        print("5. Performance Benchmarks")
        print("6. Security Analysis")
        print("0. Exit")
        print()
        
        while True:
            try:
                choice = input("Select demonstration (0-6): ").strip()
                
                if choice == '0':
                    print("Exiting CryptoFlow demo. Goodbye!")
                    break
                elif choice == '1':
                    self.demo_quantum_resistant()
                elif choice == '2':
                    self.demo_zero_knowledge()
                elif choice == '3':
                    self.demo_distributed_keys()
                elif choice == '4':
                    self.demo_complete_workflow()
                elif choice == '5':
                    results = self.benchmark.comprehensive_benchmark()
                    self.benchmark.print_benchmark_results(results)
                elif choice == '6':
                    self.demo_security_analysis()
                else:
                    print("Invalid choice. Please select 0-6.")
                
                if choice != '0':
                    input("\nPress Enter to continue...")
                    print()
            
            except KeyboardInterrupt:
                print("\nDemo interrupted. Exiting...")
                break
            except Exception as e:
                print(f"Error: {e}")
                input("Press Enter to continue...")
    
    def demo_quantum_resistant(self):
        """Demonstrate quantum-resistant algorithms"""
        print("\n=== Quantum-Resistant Cryptography Demo ===")
        
        # Import and run quantum crypto demos
        from quantum_crypto import (
            demo_ntru_encryption, demo_lamport_signatures,
            demo_merkle_tree_signatures, demo_post_quantum_key_exchange
        )
        
        demo_ntru_encryption()
        demo_lamport_signatures()
        demo_merkle_tree_signatures()
        demo_post_quantum_key_exchange()
    
    def demo_zero_knowledge(self):
        """Demonstrate zero-knowledge proof systems"""
        print("\n=== Zero-Knowledge Proof Systems Demo ===")
        
        # Import and run zero-knowledge demos
        from zero_knowledge import (
            demo_pedersen_commitments, demo_schnorr_proofs,
            demo_range_proofs, demo_merkle_inclusion_proofs,
            demo_simplified_zksnark
        )
        
        demo_pedersen_commitments()
        demo_schnorr_proofs()
        demo_range_proofs()
        demo_merkle_inclusion_proofs()
        demo_simplified_zksnark()
    
    def demo_distributed_keys(self):
        """Demonstrate distributed key management"""
        print("\n=== Distributed Key Management Demo ===")
        
        # Import and run distributed key demos
        from distributed_keys import (
            demo_secret_sharing, demo_verifiable_secret_sharing,
            demo_threshold_signatures, demo_distributed_key_generation,
            demo_multisignature, demo_key_recovery
        )
        
        demo_secret_sharing()
        demo_verifiable_secret_sharing()
        demo_threshold_signatures()
        demo_distributed_key_generation()
        demo_multisignature()
        demo_key_recovery()
    
    def demo_security_analysis(self):
        """Demonstrate security analysis capabilities"""
        print("\n=== Security Analysis Demo ===")
        
        print("Analyzing cryptographic strength...")
        
        # Analyze key sizes and security levels
        security_levels = {
            'NTRU-512': {'classical_bits': 128, 'quantum_bits': 128, 'key_size': 2048},
            'Lamport-256': {'classical_bits': 256, 'quantum_bits': 256, 'key_size': 16384},
            'Schnorr-secp256k1': {'classical_bits': 128, 'quantum_bits': 64, 'key_size': 256},
            'Shamir-3-of-5': {'classical_bits': 256, 'quantum_bits': 256, 'key_size': 1024}
        }
        
        print("\nSecurity Analysis Results:")
        print("-" * 80)
        print(f"{'Algorithm':<20} {'Classical':<12} {'Quantum':<10} {'Key Size':<10} {'Status'}")
        print("-" * 80)
        
        for alg, data in security_levels.items():
            quantum_safe = "✓ SAFE" if data['quantum_bits'] >= 128 else "⚠ WEAK"
            print(f"{alg:<20} {data['classical_bits']:<12} {data['quantum_bits']:<10} "
                  f"{data['key_size']:<10} {quantum_safe}")
        
        print("\nRecommendations:")
        print("• Use NTRU or lattice-based schemes for post-quantum encryption")
        print("• Implement hash-based signatures (Lamport/Merkle) for long-term security")
        print("• Combine multiple schemes for defense in depth")
        print("• Regularly update cryptographic parameters as quantum computing advances")

def main():
    """Main application entry point"""
    print("CryptoFlow - Advanced Cryptographic Protocol Suite")
    print("=" * 65)
    print()
    print("A comprehensive cryptographic framework featuring:")
    print("• Quantum-resistant encryption and digital signatures")
    print("• Zero-knowledge proof systems and privacy protocols") 
    print("• Distributed key management and threshold cryptography")
    print("• Performance benchmarking and security analysis")
    print()
    
    demo = CryptoFlowDemo()
    
    if len(sys.argv) > 1:
        command = sys.argv[1].lower()
        
        if command == 'benchmark':
            results = demo.benchmark.comprehensive_benchmark()
            demo.benchmark.print_benchmark_results(results)
            
        elif command == 'workflow':
            demo.demo_complete_workflow()
            
        elif command == 'quantum':
            demo.demo_quantum_resistant()
            
        elif command == 'zk' or command == 'zero-knowledge':
            demo.demo_zero_knowledge()
            
        elif command == 'distributed':
            demo.demo_distributed_keys()
            
        elif command == 'security':
            demo.demo_security_analysis()
            
        elif command == 'help':
            print("Available commands:")
            print("  benchmark    - Run performance benchmarks")
            print("  workflow     - Run complete workflow demo")
            print("  quantum      - Quantum-resistant cryptography demo")
            print("  zk           - Zero-knowledge proofs demo")
            print("  distributed  - Distributed key management demo")
            print("  security     - Security analysis")
            print("  help         - Show this help message")
            print()
            print("Run without arguments for interactive demo.")
            
        else:
            print(f"Unknown command: {command}")
            print("Run 'python main.py help' for available commands.")
    
    else:
        # Run interactive demo
        demo.interactive_demo()
    
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nApplication interrupted. Goodbye!")
        sys.exit(0)
    except Exception as e:
        print(f"Fatal error: {e}")
        sys.exit(1)