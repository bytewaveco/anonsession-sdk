# Security policy

## Report a vulnerability privately

Email [support@anonsession.com](mailto:support@anonsession.com?subject=Security) with **Security** in the subject. Please keep vulnerability details out of public issues and pull requests.

Include the affected package, version, runtime, steps to reproduce with test data, and the impact you observed. Remove real credentials, tokens, claim codes, and personal data from examples and logs.

See the [security contact record](https://anonsession.com/.well-known/security.txt) and [AnonSession security overview](https://anonsession.com/security/).

## Scope

This policy covers all 13 SDK packages in this repository, including their examples and distribution files.

- TypeScript / JavaScript, Python, Rust, Go, and Ruby
- Java, Kotlin, C# / .NET, and PHP
- Swift, Elixir, Dart / Flutter, and C++20

## Cryptography

The AnonSession server uses the OpenSSL 3.5+ FIPS provider for application cryptography. SDKs verify signatures locally using their runtime's native cryptography or pure-language libraries. The SDKs are not FIPS-certified. If your deployment requires a validated module, check the module, version, and operating mode used by your own runtime.
