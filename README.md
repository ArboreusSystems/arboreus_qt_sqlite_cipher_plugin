ASQLITECIPHER plugin for Qt 6+ mobile iOS, Android and MacOS applications
====================

This is deeply redeveloped fork of https://github.com/devbean/qtciphersqliteplugin. The decision to redevelop original plugin made because of repository contain last commit 5 years ago and has no support of iOS and Android devices at time of writing this notice.

ASQLITECIPHER plugin tested with Qt 6.12.1 framework for using it on iOS, Android and MacOS. It could be used on Windows and Linux too within some platform related adjustments of memory hardening. Feel free to adjust it by your own and run test application added to this plugin.

Under the hood of this plugin Sqlite3MC 2.7.0 library https://github.com/utelle/SQLite3MultipleCiphers. 
Sqlite3MC library under the MIT license.

Support developing, mainating and testing ASQLiteCipher plugin via [![Tribute](https://shields.io)](https://web.tribute.tg/d/VSb) or via [![Telegram](https://shields.io)](https://t.me/tribute/app?startapp=dVSb) or just by giving the star to this repository.

Arboreus on [![YouTube](https://shields.io)](https://www.youtube.com/@ArboreusSystems) / [![Telegram](https://shields.io)](https://t.me/ArboreusSystems).

## Security Architecture & Memory Hardening

`ASQLITECIPHER` routes **100% of SQLite's internal allocations** through a dedicated, hardened slab allocator (`ASqliteCipherSecureMemory`):

* **Fail-Closed Initialization:** `ASQLiteCipherDriver` refuses to open any database connection or wrap a raw `sqlite3*` handle until `ASQLiteCipherDriver::mInstallSecureMemory()` has succeeded, guaranteeing SQLite never silently falls back to the unprotected system heap.
* **Anti-Swap (`mlock`):** Automatically raises `RLIMIT_MEMLOCK` to its hard ceiling and locks active database slabs into physical RAM so sensitive pages are not written to swap. *(On platforms with tight per-process limits such as Android's 64 KiB cap, excess slabs degrade gracefully while keeping all other protections active.)*
* **Anti-Dump (`MADV_DONTDUMP` / `RLIMIT_CORE`):** Excludes all protected SQLite memory regions from OS crash dumps and core files (`DumpableBytes == 0`).
* **Anti-Fork (`MADV_WIPEONFORK` / `VM_INHERIT_NONE`):** Ensures forked child processes cannot inherit readable copies of key material or cached database pages.
* **Compiler-Proof Zeroing on Free & Realloc:** Every freed or reallocated block is scrubbed with a memory-barrier-enforced wipe before reuse or `munmap()`, and Qt query parameter/result buffers are cleansed as rows advance or statements reset.
* **Zero-Allocation Key Handling:** Passwords and `QSQLITE_UPDATE_KEY` re-keying options are encoded directly into locked buffers without intermediate `QString` heap copies.

---

## Static Linking Setup (Recommended)

Linking the plugin statically eliminates external `.so`/`.dylib` deployment, avoids runtime plugin-loading risks, and guarantees a single process-wide allocator state across multiple database connections.

### 1. CMake Configuration

Add the `sqlitecipher` subdirectory with static plugin linkage enabled and link the target to your application:

```cmake
# Configure the plugin as a static library/plugin
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
add_subdirectory(asqlitecipher)

target_link_libraries(YourApp PRIVATE
    Qt6::Core
    Qt6::Sql
    ASqliteCipherDriverPlugin
)
```

*(Note: Do not compile the `sqlitecipher/*.cpp` source files a second time inside your application target.)*

### 2. Application Startup (`main.cpp`)

Call `ASQLiteCipherDriver::mInstallSecureMemory()` **at the very start of `main()`**—before `QCoreApplication` / `QGuiApplication` or any `QSqlDatabase` call initializes SQLite:

```cpp
#include <QGuiApplication>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QtPlugin>

#include <asqlitecipherdriver.h>

// Import the static Qt SQL plugin (if built with qt_add_plugin ... STATIC)
Q_IMPORT_PLUGIN(ASqliteCipherDriverPlugin)

int main(int argc, char* argv[]) {

    // 1. Install SQLite protected memory BEFORE Qt or SQLite initializes
    if (!ASQLiteCipherDriver::mInstallSecureMemory()) {
        qFatal("Unable to install protected memory for SQLite.");
        return -1;
    }

    QGuiApplication app(argc, argv);

    // 2. Open an encrypted database (multiple named connections are supported)
    QSqlDatabase db = QSqlDatabase::addDatabase(QStringLiteral("ASQLITECIPHER"), QStringLiteral("main_vault"));
    db.setDatabaseName(QStringLiteral("vault.db"));
    db.setPassword(QStringLiteral("your-strong-passphrase"));
    db.setConnectOptions(QStringLiteral("QSQLITE_CREATE_KEY"));

    if (!db.open()) {
        qCritical() << "Database open failed:" << db.lastError().text();
        return -1;
    }

    QSqlQuery query(db);
    query.exec(QStringLiteral("CREATE TABLE IF NOT EXISTS secrets (id INTEGER PRIMARY KEY, value TEXT)"));

    return app.exec();
}
```

### 3. Inspecting Protected Memory Diagnostics (Optional)

You can inspect live locked vs. unlocked memory usage at any point via `ASqliteCipherSecureMemory::fMemoryStats()`:

```cpp
#include <asqliteciphermemory.h>

const auto stats = ASqliteCipherSecureMemory::fMemoryStats();
qDebug() << "Locked (KiB):" << (stats.LockedBytes / 1024)
         << "Unlocked (KiB):" << (stats.UnlockedBytes / 1024)
         << "Dumpable (KiB):" << (stats.DumpableBytes / 1024);
```

## Author

* **Arboreus Systems** – [arboreus.systems](https://arboreus.systems)