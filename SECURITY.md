# Security policy

Report vulnerabilities privately through [GitHub security advisories](https://github.com/balint-kocsis/PQC-Migration-Tester/security/advisories/new). Sign in to GitHub to open the form. Include the affected commit, expected and actual behavior, and reproduction steps using synthetic data. Keep credentials, private keys, and proprietary artifacts out of reports.

The CLI validates bounded UTF-8 JSON against bundled local schemas. Treat policies, evidence, artifacts and baselines as untrusted. The operator must authorize the policy and obtain authenticated, fresh report digests independently. Evidence can identify a system. Doctor omits installation paths by default. Review historical reports and output from `doctor --show-paths` before sharing.

Use stable, user-private local directories for inputs, executables, temporary storage and reports. The CLI rejects links and checks the opened file identity. It assumes attackers cannot concurrently replace parent directories, mounted filesystems or the selected executable. Publication links a completed private file to a new name. POSIX files use mode 0600. On Windows protect the directory with a private ACL, especially on Python versions without restricted temporary directory creation. Shell redirection is outside these protections.

Provider binaries, Python wheels, trusted schema files, the user temporary directory and the runner are part of the trust boundary. Run as a standard user with OS isolation for untrusted native code. Fixtures use synthetic data or public reference-vector material.

The standalone adapter requires a trusted local OpenSSL executable. It runs without a shell, disables external OpenSSL configuration, discards stderr and limits each call to 30 seconds and 32 KiB of stdout. Both adapters limit messages to 64 MiB. Treat context bytes as public because OpenSSL receives them as hexadecimal command arguments.

Detached verification requires an independently authorized policy and key digest. Treat the context as public. The application never signs submitted files. Cross-provider verification sends the exact payload, public key and signature to the trusted OpenSSL CLI.

OpenSSL operations temporarily store disposable key material, messages, public keys and signatures in per-call directories. Files are created exclusively with mode 0600 on POSIX. Use a user-private temporary directory on Windows where access depends on ACLs. Cleanup runs on normal return and exceptions. Process termination can leave files behind, and memory or storage zeroization is not guaranteed.

ML-KEM runs use disposable recipients only. OpenSSL encapsulation writes its 32-byte result into a pre-created restricted file inside the temporary workspace. Decapsulation returns bytes through a bounded private pipe. Secrets are compared in memory. Reports exclude shared values, their digests, seeds and private keys. Protect temporary storage as described above.

Discovery reads explicitly selected files and immediate directory entries only. It rejects links, special files, URL and UNC paths, remote Windows drives and recognized Linux network mounts. Verify storage locality independently, especially for virtual filesystems and synchronized folders. No certificate URLs are followed. Use public files only. A skipped private PEM block still passes through the file buffer. Inventory fingerprints can identify assets, and `discover --show-paths` includes local paths in both terminal and JSON output.

For offline TLS assessment, authorize the evidence producer and the mapping of one session to an opaque service identifier. Obtain the exact sanitized record digest independently and check freshness. A pin cannot correct inaccurate source data or an ambiguous service mapping. Protect service identifiers and digests against correlation. Supply no raw logs, addresses, credentials or packet captures. The recorded group establishes no peer identity or server-wide posture.

## Repository controls

The [default branch rules](https://github.com/balint-kocsis/PQC-Migration-Tester/rules/30562674) require a pull request, resolved review conversations and ten passing checks against the current base branch. These cover the distribution build, secret scan and eight Linux and Windows jobs. The rules block force pushes and branch deletion.

Owner approval is required for merges, releases, repository settings and security exceptions. The branch rules allow the owner to merge without a second reviewer.
