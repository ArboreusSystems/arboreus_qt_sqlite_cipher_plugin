# ASQLITECIPHER: Qt SQL driver with SQLite3 Multiple Ciphers encryption.
# Needs Qt 6.12 or later and CMake 3.24 or later.
#
# The plugin is always built as a static library and linked into the
# application. There are two ways to use it.
#
# ------------------------------------------------------------------------
# 1. Install it into the Qt kit (every application gets it on its own)
# ------------------------------------------------------------------------
# Build this project with the Qt kit, then install the plugin into it:
#
#   cmake -S <this project> -B build -DCMAKE_PREFIX_PATH=<Qt kit>
#         (iOS / Android: configure with <Qt kit>/bin/qt-cmake instead)
#   cmake --build build --target install_plugin
#
# Install Debug and Release one after the other to have both in the kit.
# Each Qt kit has its own copy: install once for every kit you use (iOS
# device, iOS simulator, every Android ABI, macOS, ...).
#
# From then on every executable and shared library built with that kit that
# links Qt6::Sql gets the driver, with no change to the application project:
#
#   find_package(Qt6 REQUIRED COMPONENTS Sql)
#   target_link_libraries(myapp PRIVATE Qt6::Sql)
#   ...
#   QSqlDatabase::addDatabase("ASQLITECIPHER");
#
# To leave the driver out of one application:
#   qt_import_plugins(myapp EXCLUDE Qt6::ASqliteCipherDriverPlugin)
#
# ------------------------------------------------------------------------
# 2. Add it to an application project (nothing installed into Qt)
# ------------------------------------------------------------------------
# Copy this "asqlitecipher" folder into the application project and add to the
# application's CMakeLists.txt, after find_package(Qt6 ...):
#
#   add_subdirectory(sqlitecipher)
#   fASqliteCipherUsePlugin(myapp)
#
# The plugin is compiled together with the application and linked into it
# statically; no code is needed in the application to register the driver.
# fASqliteCipherUsePlugin() is defined at the end of this file. It does the same
# as target_link_libraries(myapp PRIVATE ASqliteCipher::Plugin), and in
# addition leaves out the copy from the Qt kit if the plugin is also installed
# there (way 1), so the driver is never linked in twice.
#
# Options (set them before add_subdirectory() or with -D on the command line):
#   A_SQLITECIPHER_HARDENING   compiler hardening flags (default ON)
# ------------------------------------------------------------------------

enable_language(C)

set(A_NAME_TARGET asqlitecipher)
set(A_NAME_TARGET_SQLITE3MC sqlite3mc)

find_package(Qt6 6.12 REQUIRED COMPONENTS Core CorePrivate Sql SqlPrivate)

# SQLite3 Multiple Ciphers build configuration. The driver includes the
# amalgamation header, so both targets below get the same definitions.
set(A_SQLITE3MC_DEFINITIONS
    THREADSAFE=1
    SQLITE_MAX_ATTACHED=10
    SQLITE_SOUNDEX
    SQLITE_ENABLE_EXPLAIN_COMMENTS
    SQLITE_ENABLE_COLUMN_METADATA
    CODEC_TYPE=CODEC_TYPE_CHACHA20
    SQLITE_SECURE_DELETE
    SQLITE_ENABLE_FTS3
    SQLITE_ENABLE_FTS3_PARENTHESIS
    SQLITE_ENABLE_FTS4
    SQLITE_ENABLE_FTS5
    SQLITE_ENABLE_JSON1
    SQLITE_ENABLE_RTREE
    SQLITE_CORE
    SQLITE_ENABLE_EXTFUNC
    SQLITE_ENABLE_CSV
    SQLITE_ENABLE_SHA3
    SQLITE_ENABLE_CARRAY
    SQLITE_ENABLE_FILEIO
    SQLITE_ENABLE_SERIES
    SQLITE_TEMP_STORE=2
    SQLITE_USE_URI
    SQLITE_OMIT_LOAD_EXTENSION
    SQLITE_OMIT_COMPLETE
)
# Compile-time hardening for both targets of the plugin (clang on macOS, iOS
# and Android). Flags the compiler does not know are skipped.
option(A_SQLITECIPHER_HARDENING "Build the plugin with compiler and linker hardening flags" ON)

include(CheckCCompilerFlag)
include(CheckCSourceCompiles)

function(fASqliteCipherHardening A_TARGET)

    if(NOT A_SQLITECIPHER_HARDENING)
        return()
    endif()

    # Export nothing but the Qt plugin entry points: the bundled SQLite stays
    # private to the plugin.
    set_target_properties(${A_TARGET} PROPERTIES
        C_VISIBILITY_PRESET hidden
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON
        POSITION_INDEPENDENT_CODE ON
    )

    # Stack canaries for every function with a local array or address-taken local.
    check_c_compiler_flag(-fstack-protector-strong A_SQLITECIPHER_HAS_STACK_PROTECTOR_STRONG)
    if(A_SQLITECIPHER_HAS_STACK_PROTECTOR_STRONG)
        target_compile_options(${A_TARGET} PRIVATE -fstack-protector-strong)
    endif()

    # Uninitialized stack variables read as zero instead of leftover data.
    check_c_compiler_flag(-ftrivial-auto-var-init=zero A_SQLITECIPHER_HAS_AUTO_VAR_INIT_ZERO)
    if(A_SQLITECIPHER_HAS_AUTO_VAR_INIT_ZERO)
        target_compile_options(${A_TARGET} PRIVATE -ftrivial-auto-var-init=zero)
    endif()

    # Bounds-checked libc string / memory functions. Needs optimization, so it
    # is left out of Debug builds. Level 3 also checks buffers whose size is
    # only known at run time; it needs __builtin_dynamic_object_size in the
    # compiler. C library headers that do not implement level 3 (yet) treat
    # it as level 2, so asking for 3 never gives less than 2.
	check_c_source_compiles(
		"int main(int argc, char **argv){
			(void)argv; char buf[8];
			return (int)__builtin_dynamic_object_size(buf, 1) - 8 + argc - argc;
		}"
		A_SQLITECIPHER_HAS_DYNAMIC_OBJECT_SIZE
	)
    if(A_SQLITECIPHER_HAS_DYNAMIC_OBJECT_SIZE)
        set(A_FORTIFY_LEVEL 3)
    else()
        set(A_FORTIFY_LEVEL 2)
    endif()
    target_compile_options(${A_TARGET}
        PRIVATE
            "$<$<NOT:$<CONFIG:Debug>>:SHELL:-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=${A_FORTIFY_LEVEL}>"
    )

    # Format string mistakes are errors.
    target_compile_options(${A_TARGET}
        PRIVATE
            -Wformat -Wformat-security -Werror=format-security
    )

    if(ANDROID)
        # Pointer authentication and branch target identification on arm64.
        if(ANDROID_ABI STREQUAL "arm64-v8a")
            check_c_compiler_flag(-mbranch-protection=standard A_SQLITECIPHER_HAS_BRANCH_PROTECTION)
            if(A_SQLITECIPHER_HAS_BRANCH_PROTECTION)
                target_compile_options(${A_TARGET} PRIVATE -mbranch-protection=standard)
            endif()
        endif()

        # Read-only relocations, immediate binding, non-executable stack.
        get_target_property(A_TARGET_TYPE ${A_TARGET} TYPE)
        if(A_TARGET_TYPE STREQUAL "MODULE_LIBRARY" OR A_TARGET_TYPE STREQUAL "SHARED_LIBRARY")
            target_link_options(${A_TARGET} PRIVATE
                "LINKER:-z,relro"
                "LINKER:-z,now"
                "LINKER:-z,noexecstack"
            )
        endif()
    endif()
endfunction()

# The amalgamation is compiled on its own so that its C flags stay local to it.
add_library(${A_NAME_TARGET_SQLITE3MC}
    OBJECT
        sqlite3/sqlite3mc_amalgamation.c
        sqlite3/sqlite3mc_amalgamation.h
)
set_target_properties(${A_NAME_TARGET_SQLITE3MC}
    PROPERTIES
        POSITION_INDEPENDENT_CODE ON
        AUTOMOC OFF
)
target_compile_definitions(${A_NAME_TARGET_SQLITE3MC}
    PRIVATE
        ${A_SQLITE3MC_DEFINITIONS}
)

fASqliteCipherHardening(${A_NAME_TARGET_SQLITE3MC})

target_compile_options(${A_NAME_TARGET_SQLITE3MC}
    PRIVATE
        -w -Wno-error=format-security
)

# Hardware accelerated ciphers are selected at run time. Apple targets need no
# extra flags; for Android these are the flags the SQLite3 Multiple Ciphers
# project uses itself.
if(ANDROID)
	if(ANDROID_ABI STREQUAL "arm64-v8a")
        target_compile_options(${A_NAME_TARGET_SQLITE3MC}
            PRIVATE
                -march=armv8-a+crypto
                -mbranch-protection=standard
		)
	elseif(ANDROID_ABI STREQUAL "armeabi-v7a")
        target_compile_options(${A_NAME_TARGET_SQLITE3MC}
            PRIVATE
                -march=armv7-a
                -mfpu=neon
		)
	elseif(ANDROID_ABI STREQUAL "x86_64")
        target_compile_options(${A_NAME_TARGET_SQLITE3MC}
            PRIVATE
                -mvaes
                -fcf-protection=full
		)
	elseif(ANDROID_ABI STREQUAL "x86")
        target_compile_options(${A_NAME_TARGET_SQLITE3MC}
            PRIVATE
                -maes
                -msse4.2
		)
	endif()
endif()


# -----------------------------------------------
# The plugin is always a static library, whatever kind of Qt it is built with
# (static Qt on iOS, shared Qt on Android, macOS, Linux and Windows).
#
# qt_add_plugin(STATIC) also creates the object library "sqlitecipher_init",
# which holds Q_IMPORT_PLUGIN(ASqliteCipherDriverPlugin). Whatever links the
# "sqlitecipher" target also gets that object, so the driver registers itself
# with Qt without any code in the application.

qt_add_plugin(${A_NAME_TARGET} STATIC
    PLUGIN_TYPE sqldrivers
    CLASS_NAME ASqliteCipherDriverPlugin
    OUTPUT_TARGETS A_SQLITECIPHER_INIT_TARGET
)
add_library(ASqliteCipher::Plugin ALIAS ${A_NAME_TARGET})

# The init object library must hold nothing but the Q_IMPORT_PLUGIN object.
set_target_properties(${A_SQLITECIPHER_INIT_TARGET}
	PROPERTIES
		AUTOMOC OFF
		AUTOUIC OFF
		AUTORCC OFF
)

target_sources(${A_NAME_TARGET}
    PRIVATE
        $<TARGET_OBJECTS:sqlite3mc>
        ASqliteCipherDriverPlugin.json
        asqlitecipherdatamodels.h
        asqliteciphermain.cpp
        asqlitecipherdriver.cpp
        asqlitecipherdriver.h
        asqliteciphermemory.cpp
        asqliteciphermemory.h
        asqliteciphersecurebuffer.h
        asqliteciphersecurebuffer.cpp
        asqlitecipherprivate.h
)

target_include_directories(${A_NAME_TARGET}
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/sqlite3>
)

target_compile_definitions(${A_NAME_TARGET}
	PRIVATE
		QT_NO_CAST_TO_ASCII
		QT_NO_CAST_FROM_ASCII
		${A_SQLITE3MC_DEFINITIONS}
)

set_target_properties(${A_NAME_TARGET}
	PROPERTIES
		OUTPUT_NAME asqlitecipher
		DEBUG_POSTFIX _debug
		AUTOMOC ON
		CXX_STANDARD 17
		CXX_STANDARD_REQUIRED ON
		ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/plugins/sqldrivers"
)

fASqliteCipherHardening(${A_NAME_TARGET})

# The private Qt headers are only needed to compile the driver. They are kept
# out of the link interface, so an application needs nothing but Core and Sql.
target_link_libraries(${A_NAME_TARGET}
	PRIVATE
		Qt6::Core
		Qt6::Sql
		$<BUILD_INTERFACE:Qt6::CorePrivate>
		$<BUILD_INTERFACE:Qt6::SqlPrivate>
)

# -----------------------------------------------
# Links the plugin of this build tree statically into an application target
# (the demo and the test, or an application that added this folder with
# add_subdirectory()):
#
#   fASqliteCipherUsePlugin(myapp)
#
# The same as target_link_libraries(myapp PRIVATE ASqliteCipher::Plugin), but
# if the plugin is also installed in the Qt kit (see below), the copy from the
# kit is left out, so the driver is not linked in twice.
function(fASqliteCipherUsePlugin IN_TARGET)

    if(TARGET Qt6::ASqliteCipherDriverPlugin)
        qt_import_plugins(${IN_TARGET} EXCLUDE Qt6::ASqliteCipherDriverPlugin)
    endif()

    target_link_libraries(${IN_TARGET}
        PRIVATE
            ASqliteCipher::Plugin
    )

    # Every Android package needs Qt Gui: androiddeployqt only deploys the
    # Android platform plugin (libplugins_platforms_qtforandroid.so) when the
    # application links Qt Gui.
    if(ANDROID)
        find_package(Qt6 6.12 REQUIRED COMPONENTS Gui)
        target_link_libraries(${IN_TARGET}
            PRIVATE
                Qt6::Gui
        )
    endif()

endfunction()

# -----------------------------------------------
# Installation into the Qt kit. Only offered when this is the main project,
# so that it never becomes part of an application's own install step.
# Run one of these from the build folder:
#   cmake --install .                         (add "--config Release" for Xcode builds)
#   cmake --build . --target install_plugin   (builds the plugin first, installs only the plugin)
# Install Debug and Release one after the other to have both in the kit.
#
# Installed into the kit:
#  - plugins/sqldrivers/libasqlitecipher[_debug].a (asqlitecipher[_debug].lib on Windows)
#  - plugins/sqldrivers/objects-<config>/ASqliteCipherDriverPlugin_init/...,
#    the object that registers the driver with Qt
#  - lib/cmake/Qt6Sql/Qt6ASqliteCipherDriverPlugin*.cmake, which register
#    the plugin with Qt Sql the same way Qt's own static plugins are
#
# From then on Qt links the driver into every executable and shared library
# built with this kit that links Qt6::Sql (on Android that is the
# application library), with no change to the application project.
# An application can leave it out with
#   qt_import_plugins(myapp EXCLUDE Qt6::ASqliteCipherDriverPlugin)
#
# Each Qt kit has its own copy: Qt 6.12 ships separate kits for the iOS
# device and the iOS simulator, and one kit per Android ABI. Build and install
# the plugin once with each kit you use.

get_filename_component(A_SQLITECIPHER_PROJECT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
if(CMAKE_SOURCE_DIR STREQUAL A_SQLITECIPHER_PROJECT_DIR)

    set(A_SQLITECIPHER_INSTALL_DIR "${QT6_INSTALL_PREFIX}/${QT6_INSTALL_PLUGINS}/sqldrivers"
        CACHE PATH
            "Directory the ${A_NAME_TARGET} plugin is installed to"
    )
    set(A_SQLITECIPHER_CMAKE_INSTALL_DIR "${Qt6Sql_DIR}"
        CACHE PATH
            "Directory the CMake files registering the plugin with Qt are installed to"
    )
	message(STATUS "${A_NAME_TARGET} plugin install directory: ${A_SQLITECIPHER_INSTALL_DIR}")
	message(STATUS "${A_NAME_TARGET} Qt registration directory: ${A_SQLITECIPHER_CMAKE_INSTALL_DIR}")

    # Paths in the CMake files are relative to their own folder, so the kit
    # can still be moved after the installation.
    file(RELATIVE_PATH A_SQLITECIPHER_RELATIVE_DIR
        "${A_SQLITECIPHER_CMAKE_INSTALL_DIR}" "${A_SQLITECIPHER_INSTALL_DIR}")

    set(A_CONFIG_GENEX "$<IF:$<BOOL:$<CONFIG>>,$<CONFIG>,NoConfig>")
    set(A_INIT_OBJECT_DIR "objects-${A_CONFIG_GENEX}/ASqliteCipherDriverPlugin_init")
    set(A_INIT_OBJECT_NAME "ASqliteCipherDriverPlugin_init${CMAKE_CXX_OUTPUT_EXTENSION}")

	install(TARGETS ${A_NAME_TARGET}
		ARCHIVE DESTINATION "${A_SQLITECIPHER_INSTALL_DIR}" COMPONENT ${A_NAME_TARGET}
    )

    install(FILES "$<TARGET_OBJECTS:${A_SQLITECIPHER_INIT_TARGET}>"
        DESTINATION "${A_SQLITECIPHER_INSTALL_DIR}/${A_INIT_OBJECT_DIR}"
        RENAME "${A_INIT_OBJECT_NAME}"
		COMPONENT ${A_NAME_TARGET}
    )

    install(FILES Qt6ASqliteCipherDriverPluginConfig.cmake
		DESTINATION "${A_SQLITECIPHER_CMAKE_INSTALL_DIR}" COMPONENT ${A_NAME_TARGET}
    )

    # One file per build configuration, with the location of its library and
    # its init object.
    set(A_CONFIG_UPPER "$<UPPER_CASE:${A_CONFIG_GENEX}>")
    set(A_PLUGIN_DIR "\${CMAKE_CURRENT_LIST_DIR}/${A_SQLITECIPHER_RELATIVE_DIR}")
    file(GENERATE
        OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/qtkit/Qt6ASqliteCipherDriverPluginTargets-${A_CONFIG_GENEX}.cmake"
		CONTENT "# Generated by the ${A_NAME_TARGET} project for the ${A_CONFIG_GENEX} build.
set_property(TARGET Qt6::ASqliteCipherDriverPlugin APPEND PROPERTY IMPORTED_CONFIGURATIONS ${A_CONFIG_UPPER})
set_target_properties(Qt6::ASqliteCipherDriverPlugin PROPERTIES
	IMPORTED_LOCATION_${A_CONFIG_UPPER} \"${A_PLUGIN_DIR}/$<TARGET_FILE_NAME:${A_NAME_TARGET}>\"
)
set_property(TARGET Qt6::ASqliteCipherDriverPlugin_init APPEND PROPERTY IMPORTED_CONFIGURATIONS ${A_CONFIG_UPPER})
set_target_properties(Qt6::ASqliteCipherDriverPlugin_init PROPERTIES
    IMPORTED_OBJECTS_${A_CONFIG_UPPER} \"${A_PLUGIN_DIR}/${A_INIT_OBJECT_DIR}/${A_INIT_OBJECT_NAME}\"
)
"
    )
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/qtkit/Qt6ASqliteCipherDriverPluginTargets-${A_CONFIG_GENEX}.cmake"
		DESTINATION "${A_SQLITECIPHER_CMAKE_INSTALL_DIR}" COMPONENT ${A_NAME_TARGET}
    )

    add_custom_target(install_plugin
		COMMAND "${CMAKE_COMMAND}" --install "${CMAKE_BINARY_DIR}" --component ${A_NAME_TARGET} --config "$<CONFIG>"
		DEPENDS ${A_NAME_TARGET} ${A_SQLITECIPHER_INIT_TARGET}
		COMMENT "Installing the ${A_NAME_TARGET} plugin to ${A_SQLITECIPHER_INSTALL_DIR}"
        VERBATIM
    )

endif()
