# Demo: the ASQLITECIPHER plugin linked into the application as a static
# library, with plain target_link_libraries() and no helper function.
#
# ASqliteCipher::Plugin is the static library built in ../sqlitecipher. Linking
# it also brings in the object that registers the driver with Qt
# (Q_IMPORT_PLUGIN), so main.cpp needs no code to register the driver.

set(A_NAME_TARGET demo_static)

qt_add_executable(${A_NAME_TARGET}
    main.cpp
)

target_link_libraries(${A_NAME_TARGET}
    PRIVATE
        Qt6::Core
        Qt6::Sql
        ASqliteCipher::Plugin
)

# Every Android package needs Qt Gui: androiddeployqt only deploys the Android
# platform plugin (libplugins_platforms_qtforandroid.so) when the application
# links Qt Gui.
if(ANDROID)
    find_package(Qt6 6.12 REQUIRED COMPONENTS Gui)
    target_link_libraries(${A_NAME_TARGET} PRIVATE Qt6::Gui)
endif()

# main.cpp calls SQLiteCipherDriver::mInstallSecureMemory(), so it needs the
# driver's headers (and the SQLite3 Multiple Ciphers header they include).
target_include_directories(${A_NAME_TARGET}
    PRIVATE
        ${PROJECT_SOURCE_DIR}/asqlitecipher
        ${PROJECT_SOURCE_DIR}/asqlitecipher/sqlite3
)

# If the plugin is also installed in the Qt kit, Qt links the kit's copy into
# every application that uses Qt Sql. Leave that copy out, so the driver is
# linked only once (from this build tree).
if(TARGET Qt6::ASqliteCipherDriverPlugin)
    qt_import_plugins(demo_static EXCLUDE Qt6::ASqliteCipherDriverPlugin)
endif()
