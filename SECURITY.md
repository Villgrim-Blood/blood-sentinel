# Security model

Blood Sentinel is a static review gate, not proof of security. Trust the Sentinel code, compiled core, host runtime, file system snapshot, and approved policy hashes. It assumes stable immutable roots during analysis; filesystem replacement races, a compromised runner/compiler, forged reviewer identity, and trusted approval-channel compromise are outside this model. It does not execute candidate source or resolve remote dependency URLs. Its compiler fixture executes only locally generated, synthetic code with a verified toolchain.

The candidate must never control the executable or expected policy hash. Approval files contain exact snapshot digest and fact identities; review each reason. An approval is not a signed attestation and can be forged if both policy and its trusted expected digest are controlled. Use protected reviewer workflows and immutable artifacts. Do not execute untrusted PR installation scripts or expose credentials in a privileged workflow. Do not run as root.

Unknown syntax or unsupported field fails closed rather than being silently ignored. The supported literal subset is not a replacement for compiler validation. Use compiler checks separately in an appropriately isolated environment. Limits and a timeout reduce risk, but static input is not safe to process on a privileged production host. Record evidence points to the containing record, not an individual token.

Use GitHub private vulnerability reporting if enabled. Otherwise request a private reporting channel without disclosing sensitive details publicly.
