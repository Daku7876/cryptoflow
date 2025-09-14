# WARP.md

This file provides guidance to WARP (warp.dev) when working with code in this repository.

## Essential Commands

### Running the Application
```powershell
# Run interactive demo with menu selection
python main.py

# Run complete workflow demonstration
python main.py workflow

# Run comprehensive performance benchmarks
python main.py benchmark

# Run specific module demonstrations
python main.py quantum      # Quantum-resistant cryptography
python main.py zk           # Zero-knowledge proofs
python main.py distributed  # Distributed key management
python main.py security     # Security analysis

# Show help with available commands
python main.py help
```

### Testing Individual Components
```powershell
# Test quantum-resistant cryptography
python quantum_crypto.py

# Test zero-knowledge proof systems
python zero_knowledge.py

# Test distributed key management
python distributed_keys.py

# Validate imports and basic functionality
python -c "from quantum_crypto import NTRUCrypto; from zero_knowledge import SchnorrProof; from distributed_keys import ShamirSecretSharing; print('All imports successful')"
```

### Development Operations
```powershell
# Run comprehensive security analysis
python -c "from main import CryptoFlowDemo; demo = CryptoFlowDemo(); demo.demo_security_analysis()"

# Benchmark specific algorithms
python -c "from main import CryptoFlowBenchmark; bench = CryptoFlowBenchmark(); results = bench.benchmark_quantum_crypto(); print(results)"

# Test complete cryptographic workflow
python -c "from main import CryptoFlowDemo; demo = CryptoFlowDemo(); result = demo.demo_complete_workflow(); print('Workflow result:', result)"
```

## Architecture Overview

### Core Components

**CryptoFlow** is an advanced cryptographic protocol suite implementing cutting-edge post-quantum cryptography, zero-knowledge proofs, and distributed key management. The architecture follows a modular design with three primary subsystems:

#### 1. Quantum-Resistant Cryptography (`quantum_crypto.py`)
- **NTRU-like Lattice Encryption**: Implements a lattice-based public key encryption scheme resistant to quantum attacks
- **Lamport One-Time Signatures**: Hash-based signature scheme with quantum resistance
- **Merkle Tree Signatures**: Extends Lamport signatures for multiple uses through Merkle tree authentication
- **Post-Quantum Key Exchange**: Learning With Errors (LWE) based key agreement protocol

**Key Classes:**
- `NTRUCrypto`: Lattice-based encryption with polynomial arithmetic
- `LamportSignature`: One-time quantum-resistant signatures
- `MerkleTreeSignature`: Multi-use hash-based signatures
- `PostQuantumKeyExchange`: LWE-based key agreement

#### 2. Zero-Knowledge Proof System (`zero_knowledge.py`)
- **Pedersen Commitments**: Cryptographic commitments with perfect hiding and computational binding
- **Schnorr Proofs**: Zero-knowledge proofs of discrete logarithm knowledge
- **Range Proofs**: Privacy-preserving proofs that values lie within specific ranges
- **Merkle Inclusion Proofs**: Proofs of data inclusion in Merkle trees
- **Simplified zk-SNARKs**: Educational implementation of succinct non-interactive arguments

**Key Classes:**
- `Point`: Elliptic curve point arithmetic implementation
- `PedersenCommitment`: Commitment scheme with elliptic curve cryptography
- `SchnorrProof`: Interactive zero-knowledge proofs
- `RangeProof`: Bulletproof-style range proofs
- `SimplifiedZKSNARK`: Educational zk-SNARK implementation

#### 3. Distributed Key Management (`distributed_keys.py`)
- **Shamir's Secret Sharing**: Threshold secret sharing with polynomial interpolation
- **Verifiable Secret Sharing (VSS)**: Secret sharing with cryptographic verification
- **Threshold Signatures**: Multi-party signature schemes requiring threshold cooperation
- **Distributed Key Generation (DKG)**: Secure multi-party key generation
- **Multi-Signatures**: Multiple-signer signature schemes
- **Key Recovery Protocols**: Share recovery and redistribution mechanisms

**Key Classes:**
- `ShamirSecretSharing`: Core secret sharing implementation
- `VerifiableSecretSharing`: VSS with commitment verification
- `ThresholdSignature`: Threshold signature schemes
- `DistributedKeyGeneration`: Secure DKG protocols
- `MultiSignature`: Multi-party signature verification
- `KeyRecovery`: Share recovery and redistribution

#### 4. Main Application (`main.py`)
- **CryptoFlowBenchmark**: Comprehensive performance analysis suite
- **CryptoFlowDemo**: Interactive demonstration system
- **Complete Workflow**: End-to-end cryptographic protocol demonstration
- **Security Analysis**: Cryptographic strength assessment

### Architectural Patterns

**Post-Quantum Security**: All implementations are designed to resist quantum computer attacks:
- Lattice-based encryption (NTRU) provides quantum resistance through hard lattice problems
- Hash-based signatures (Lamport/Merkle) rely only on hash function security
- Secret sharing uses information-theoretic security independent of computational assumptions

**Modular Cryptographic Design**: Each cryptographic primitive is implemented as a self-contained class:
- Abstract base classes define interfaces (`QuantumResistantCrypto`, `ZeroKnowledgeProof`, `SecretSharingScheme`)
- Concrete implementations provide specific algorithms
- Composition patterns enable complex protocols from simple primitives

**Performance-Oriented Implementation**: 
- Efficient polynomial arithmetic for lattice operations
- Optimized elliptic curve point operations
- Lagrange interpolation for secret reconstruction
- Benchmarking infrastructure for performance analysis

### Data Flow Architecture

1. **Key Generation Flow**: Parameter Setup → Cryptographic Key Generation → Key Distribution/Sharing
2. **Encryption Flow**: Message → Quantum-Resistant Encryption → Secure Transmission → Decryption
3. **Signature Flow**: Message → Secret Sharing → Threshold Signing → Signature Aggregation → Verification
4. **Zero-Knowledge Flow**: Secret Commitment → Proof Generation → Verification → Privacy Preservation

### Security Model

**Threat Model**: Protection against both classical and quantum adversaries:
- **Classical Security**: 128-256 bit security levels against conventional attacks
- **Quantum Security**: Resistance to Shor's algorithm and Grover's algorithm
- **Information-Theoretic Security**: Unconditional security for secret sharing components

**Security Parameters**:
- NTRU: 512-dimension lattice, 128-bit quantum security
- Lamport: 256-bit hash outputs, 256-bit quantum security  
- Secret Sharing: Prime field arithmetic, configurable threshold parameters
- Elliptic Curves: secp256k1 parameters for compatibility

### Performance Characteristics

- **NTRU Encryption**: ~10-50ms key generation, ~1-5ms encryption/decryption
- **Lamport Signatures**: ~50-200ms signing, <1ms verification
- **Secret Sharing**: <1ms per share generation/reconstruction
- **Zero-Knowledge Proofs**: 1-10ms proof generation, <1ms verification
- **Threshold Signatures**: 10-100ms depending on threshold and participants

## Development Notes

### Code Organization
- Each module is self-contained with minimal external dependencies
- Only standard Python libraries are used (hashlib, secrets, struct, time, etc.)
- Demonstration functions are included in each module for testing
- Main application provides unified interface and benchmarking

### Cryptographic Implementation Notes
- **Field Arithmetic**: Uses Python's built-in arbitrary precision integers
- **Prime Fields**: Curve25519 prime (2^255 - 19) for most operations
- **Random Number Generation**: Uses cryptographically secure `secrets` module
- **Hash Functions**: SHA-256 for all cryptographic hashing needs

### Adding New Algorithms
1. **New Quantum-Resistant Scheme**: Implement `QuantumResistantCrypto` abstract interface
2. **New Zero-Knowledge Proof**: Implement `ZeroKnowledgeProof` abstract interface  
3. **New Secret Sharing**: Implement `SecretSharingScheme` abstract interface
4. **Integration**: Add to main demo and benchmark suites

### Testing Strategy
- **Demonstration-Based Testing**: Each module includes comprehensive demos
- **Round-Trip Testing**: Encrypt/decrypt and sign/verify cycles
- **Threshold Testing**: Secret sharing reconstruction with minimum shares
- **Performance Testing**: Automated benchmarking with timing analysis
- **Security Testing**: Parameter validation and edge case handling

### Extending Functionality
- **New Elliptic Curves**: Modify `EllipticCurveParams` and point arithmetic
- **Alternative Hash Functions**: Update hash function selections throughout
- **Different Security Levels**: Adjust key sizes and parameters
- **Protocol Combinations**: Create new workflows in main application

### Performance Optimization Notes
- **Polynomial Arithmetic**: Uses Horner's method and modular reduction
- **Point Operations**: Double-and-add algorithm for scalar multiplication
- **Lagrange Interpolation**: Optimized coefficient computation
- **Memory Management**: Minimal object allocation in tight loops

## Unique Features

### Novel Implementations
- **Educational zk-SNARK**: Simplified trusted setup and verification for learning
- **Hybrid Threshold Schemes**: Combination of VSS and threshold signatures
- **Complete Workflow Integration**: End-to-end protocol demonstrating all components
- **Comprehensive Benchmarking**: Performance analysis across all cryptographic primitives

### Advanced Capabilities
- **Quantum-Classical Bridge**: Demonstrates transition from classical to post-quantum cryptography
- **Multi-Party Protocols**: Full implementation of distributed key generation
- **Privacy-Preserving Audits**: Range proofs for confidential transaction amounts
- **Interactive Security Analysis**: Real-time cryptographic strength assessment

### Research-Oriented Features
- **Parameterized Security**: Configurable security levels and parameters
- **Algorithm Comparison**: Side-by-side performance and security analysis
- **Educational Components**: Detailed comments and demonstration functions
- **Modular Architecture**: Easy extension and modification for research purposes