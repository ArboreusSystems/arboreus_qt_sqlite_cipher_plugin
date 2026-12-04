// Demo of the ASQLITECIPHER driver linked into the application statically.
// The driver registers itself with Qt; main() only installs protected memory
// for SQLite first (SQLiteCipherDriver::mInstallSecureMemory()).

#include <QCoreApplication>
#include <QDebug>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QTemporaryDir>

#include <asqlitecipherdriver.h>
#include <asqliteciphermemory.h>

static const char gConnection[] = "demo_static";

static void fPrintMemoryStats(const char* inStage) {

	const auto oStats = ASqliteCipherSecureMemory::fMemoryStats();
	const std::size_t oTotalBytes = oStats.LockedBytes + oStats.UnlockedBytes;

	qDebug().noquote() << QStringLiteral("[%1] Total=%2 KiB | Locked=%3 KiB | Unlocked=%4 KiB | Dumpable=%5 KiB")
		.arg(QLatin1String(inStage))
		.arg(oTotalBytes / 1024)
		.arg(oStats.LockedBytes / 1024)
		.arg(oStats.UnlockedBytes / 1024)
		.arg(oStats.DumpableBytes / 1024);
}


int main(int argc, char *argv[]) {

    // Move all of SQLite's memory into protected regions. Must run before
    // anything in the process touches SQLite; the driver refuses to open
    // connections until it has succeeded.
    if (!ASQLiteCipherDriver::mInstallSecureMemory()) {
        qCritical() << "Unable to install protected memory for SQLite.";
        return 1;
	} else {
		fPrintMemoryStats("After Install");
	}

    QCoreApplication app(argc, argv);

    qDebug() << "Available drivers:" << QSqlDatabase::drivers();
    if (!QSqlDatabase::isDriverAvailable(QStringLiteral("ASQLITECIPHER"))) {
        qCritical() << "ASQLITECIPHER driver not found: the static plugin is not linked in.";
        return 1;
    }

    QTemporaryDir oDir;
    if (!oDir.isValid()) {
        qCritical() << "Unable to create a temporary folder.";
        return 1;
    }
    const QString oPath = oDir.filePath(QStringLiteral("demo_static.db"));
    int oResult = 0;

    {
        QSqlDatabase oDb = QSqlDatabase::addDatabase(QStringLiteral("ASQLITECIPHER"), QLatin1String(gConnection));
        oDb.setDatabaseName(oPath);

        // 1. Create an encrypted database and write to it.
        oDb.setPassword(QStringLiteral("secret"));
        oDb.setConnectOptions(QStringLiteral("QSQLITE_CREATE_KEY"));
        if (!oDb.open()) {
            qCritical() << "Create failed:" << oDb.lastError().text();
            return 1;
		}

        QSqlQuery oQuery(oDb);
        oQuery.exec(QStringLiteral("create table demo (id integer, name text)"));
        oQuery.exec(QStringLiteral("insert into demo values (1, 'encrypted row')"));
        oDb.close();
        qDebug() << "Created encrypted database:" << oPath;

        // 2. Open it again with the wrong password: must fail.
        oDb.setConnectOptions();
        oDb.setPassword(QStringLiteral("wrong"));
        const bool oWrongOpened = oDb.open();
        qDebug() << "Open with wrong password:" << (oWrongOpened ? "OPENED (unexpected)" : "refused");
        if (oWrongOpened) oResult = 1;
        oDb.close();

        // 3. Open it with the right password and read the row back.
        oDb.setPassword(QStringLiteral("secret"));
        if (!oDb.open()) {
            qCritical() << "Open failed:" << oDb.lastError().text();
            return 1;
        }

        QSqlQuery oRead(oDb);
        if (oRead.exec(QStringLiteral("select id, name from demo")) && oRead.next()) {
            qDebug() << "Read back:" << oRead.value(0).toInt() << oRead.value(1).toString();
        } else {
            qCritical() << "Read failed:" << oRead.lastError().text();
            oResult = 1;
        }

		fPrintMemoryStats("While DB Open & Active");

        oDb.close();
    }

    QSqlDatabase::removeDatabase(QLatin1String(gConnection));
    return oResult;
}
