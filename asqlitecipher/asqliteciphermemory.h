// ----------------------------------------------------------
/*!
	\headerfile %{CN}
	\title
	\brief Template file files/cppheader/file.h

	\list
	\li @notice Template file classes/file.h
	\li @copyright Arboreus (http://arboreus.systems)
	\li @author Alexandr Kirilov (http://alexandr.kirilov.me)
	\li @created 15/11/2026 at 09:01:34
	\endlist
*/
// ----------------------------------------------------------

#ifndef SQLITECIPHER_SECUREMEMORY_P_H
#define SQLITECIPHER_SECUREMEMORY_P_H

// Precompiled includes

// Supported platforms
#if !defined(__APPLE__) && !defined(__ANDROID__)
#error "SQLITECIPHER protected memory supports iOS, macOS and Android only."
#endif

// System includes
#include <cstddef>
#include <cstdint>
#include <climits>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <mach/vm_inherit.h>
#endif

#if defined(__ANDROID__)
// Linux madvise() advice values, for NDK headers older than the kernel
// features (MADV_WIPEONFORK needs Linux 4.14; older kernels reject it).
#ifndef MADV_DONTFORK
#define MADV_DONTFORK 10
#endif
#ifndef MADV_DONTDUMP
#define MADV_DONTDUMP 16
#endif
#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif
#endif

// Qt includes
#include <QtCore/qlogging.h>

// Application includes
#include <asqlitecipherdatamodels.h>

// Application C includes
extern "C" {
#include <sqlite3mc_amalgamation.h>
}

// Namespace
namespace ASqliteCipherSecureMemory {

// -------------------
// Makes SQLite take all of its memory from protected regions. Has to be
// called before SQLite is initialized, that is before the first connection is
// opened. Returns false if it was too late.

bool fMemoryInstall(void);

// -------------------
// Allocation from the protected regions, for the driver's own secrets.
// Returns nullptr if no memory is available.

void* fMemoryAllocate(std::size_t inSize);

// -------------------
// Zeroes and releases memory obtained from allocate().

void fMemoryRelease(void* inPointer);

// -------------------
// Overwrites memory in a way the compiler is not allowed to optimize away.

void fMemoryZeroing(void* inPointer,std::size_t inSize);

// -------------------
// Memory data info

AMemoryStats fMemoryStats();

} // namespace ASqliteCipherSecureMemory

#endif // SQLITECIPHER_SECUREMEMORY_P_H
