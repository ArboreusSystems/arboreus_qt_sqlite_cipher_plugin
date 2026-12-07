# ASQLiteCipher plugin Security Policy

## Reporting a Vulnerability

The security of [ASQLiteCipher plugin](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin) is taken seriously.

If you believe you have discovered a security vulnerability in this project, please report it using [GitHub's private vulnerability reporting](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin/security/advisories/new) feature. Please **do not create a public issue** for _security-related reports_.

### What to Include

To help with triage and analysis, please include as much information as possible:

- A clear description of the issue
- Steps to reproduce the problem
- Affected versions
- Potential security impact
- Any proof-of-concept code, test case, or example database (if applicable)

### Response Policy

Reports are reviewed on a best-effort basis.

While reasonable effort will be made to assess and address valid security issues in a timely manner, no specific response time or remediation schedule can be guaranteed.

## Scope

[ASQLiteCipher plugin](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin) extends [SQLite3MultipleCiphers](https://utelle.github.io/SQLite3MultipleCiphers/) which in turn extends [SQLite](https://sqlite.org) with database encryption capabilities. Plugin based on Qt 6 [QSqlDatabase](https://doc.qt.io/qt-6/qsqldatabase.html) 

Security reports should focus on vulnerabilities introduced by this project, particularly in relation to its cryptographic functionality or functionality of this plugin inside of Qt 6 CMake application projects.

### In Scope

The following types of issues are generally considered in scope:

- Weaknesses or flaws in encryption implementations
- Cryptographic design or implementation issues
- Key derivation or key management problems
- Authentication or integrity protection failures
- Sensitive information leakage caused by this project
- Vulnerabilities introduced by modifications or extensions to SQLite, SQLite3MultipleCiphers or QSqlDatabase.

### Out of Scope

The following types of issues are generally considered out of scope:

- Vulnerabilities in upstream SQLite, SQLite3MultipleCiphers or   QSqlDatabase or Qt 6 itself that are not introduced or modified by this project
- Issues that require an attacker to execute arbitrary SQL statements within a target application
- Application-level misuse, insecure configuration, or incorrect integration of ASQLiteCipher 
- General SQLite, SQLite3MultipleCiphers or QSqlDatabase behavior unrelated to the encryption features provided by this project

## Upstream Vulnerabilities

[ASQLiteCipher plugin](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin) is built on top of [SQLite3MultipleCiphers](https://utelle.github.io/SQLite3MultipleCiphers/) and [SQLite](https://sqlite.org) wrapping them via the [QSqlDatabase](https://doc.qt.io/qt-6/qsqldatabase.html) mechanism.

Security issues originating from SQLite, SQLite3MultipleCiphers or Qt 6 framework itself should generally be reported directly to those respective projects unless there is clear evidence that ASQLiteCipher plugin introduces, modifies, or significantly amplifies the vulnerability.

For background on _SQLite CVEs_ and their applicability, see: [https://sqlite.org/cves.html](https://sqlite.org/cves.html).

Reports should clearly explain how a given [SQLite](https://sqlite.org), [SQLite3MultipleCiphers](https://utelle.github.io/SQLite3MultipleCiphers/), [Qt QSqlDatabase](https://doc.qt.io/qt-6/qsqldatabase.html) issue affects [ASQLiteCipher plugin](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin), particularly with respect to its _encryption-related_ functionality.

Reports that merely reference a published issue of [SQLite](https://sqlite.org) or [SQLite3MultipleCiphers](https://utelle.github.io/SQLite3MultipleCiphers/) or [Qt QSqlDatabase](https://doc.qt.io/qt-6/qsqldatabase.html) without demonstrating relevance to this project are generally considered out of scope.

## Supported Versions

Security fixes are generally applied only to the most recent release and the current development branch.

Older versions may not receive security updates.

## Coordinated Disclosure

Please do not publicly disclose security vulnerabilities before they have been reviewed and addressed.

Responsible disclosure helps protect users and ensures that fixes can be prepared before details are made public.

Thank you for helping improve the security of [ASQLiteCipher plugin](https://github.com/ArboreusSystems/arboreus_qt_sqlite_cipher_plugin).
