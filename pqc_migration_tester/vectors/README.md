# Public verification and encapsulation-key vectors

On 2026-12-26 the project extracted [NIST ACVP-Server ML-KEM-encapDecap-FIPS203](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-KEM-encapDecap-FIPS203/) groups 10 and 12 under the [NIST license below](#nist-license). Join by group and case ID. In `mlkem.json`, `id` is tcId, `ek` is lowercase public key hex and `valid` is testPassed. Cases 136–145 and 156–165 exercise public key import, with five accepted and five rejected per profile. Internal deterministic randomness, private keys and secret outputs are excluded. Real exchanges use fresh disposable material.

Upstream ML-KEM SHA-256 values

- `prompt.json`  `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d`
- `expectedResults.json`  `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122`

## Signature vectors

On 2026-12-25 the project extracted public inputs and expected results, normalized field names and removed unrelated metadata. These notices apply to the vector data.

- [National Institute of Standards and Technology ACVP-Server](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204/) at `3adf0837732eab0f801b387692b2db2166687208`. All 45 external pure FIPS 204 sigVer cases from groups 1, 3 and 5. Join prompt and expected results by group and case ID. Keys use raw encoding. Prehash and internal interfaces are outside the supported profiles.
- [Project Wycheproof](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1) at `cb2308fa39a7451e03405ef4796d62dc9924d82d`, under the [Apache 2.0 license](LICENSE-Wycheproof.txt). Selected Ed25519 cases 3, 10, 11 and cases 3, 6, 8 from each other file cover valid signatures, special values, malformed DER, truncation and bit flips. Keys use DER SubjectPublicKeyInfo. Missing context means empty bytes. This is a targeted subset.

## Upstream SHA-256

- `prompt.json`  `c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb`
- `expectedResults.json`  `09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013`
- `ed25519_test.json`  `ea80ffebac085e21cb9d3e903e7fa2b448d96702da5b31f061d0b83b430b74b3`
- `ecdsa_secp256r1_sha256_test.json`  `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332`
- `mldsa_44_verify_test.json`  `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e`
- `mldsa_65_verify_test.json`  `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`
- `mldsa_87_verify_test.json`  `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14`

## NIST license

NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.

You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
