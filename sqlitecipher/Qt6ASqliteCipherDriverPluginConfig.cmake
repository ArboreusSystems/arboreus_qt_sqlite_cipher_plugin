# Registers the ASQLITECIPHER driver with Qt Sql, the same way Qt registers
# its own static plugins. Qt Sql includes every Qt6*PluginConfig.cmake file
# next to its own CMake files when an application calls
# find_package(Qt6 COMPONENTS Sql). Qt then links the static plugin, and the
# object that registers it, into every executable and shared library that
# links Qt6::Sql.
#
# An application can leave the driver out with
#   qt_import_plugins(myapp EXCLUDE Qt6::ASqliteCipherDriverPlugin)

if(TARGET Qt6::ASqliteCipherDriverPlugin)
    return()
endif()

# One file per installed build configuration (Debug, Release, ...).
file(GLOB A_ASQLITECIPHER_CONFIG_FILES
    "${CMAKE_CURRENT_LIST_DIR}/Qt6ASqliteCipherDriverPluginTargets-*.cmake")
if(NOT A_ASQLITECIPHER_CONFIG_FILES)
    # The plugin itself is not installed (any more): stay silent.
    unset(A_ASQLITECIPHER_CONFIG_FILES)
    return()
endif()

add_library(Qt6::ASqliteCipherDriverPlugin STATIC IMPORTED)
set_target_properties(Qt6::ASqliteCipherDriverPlugin PROPERTIES
    IMPORTED_LINK_INTERFACE_LANGUAGES "C;CXX"
    INTERFACE_LINK_LIBRARIES "$<LINK_ONLY:Qt6::Core>;$<LINK_ONLY:Qt6::Sql>"
    QT_PLUGIN_TYPE "sqldrivers"
    QT_PLUGIN_CLASS_NAME "ASqliteCipherDriverPlugin"
    QT_MODULE "Sql"
    QT_DEFAULT_PLUGIN 1
)

# Holds Q_IMPORT_PLUGIN(ASqliteCipherDriverPlugin).
add_library(Qt6::ASqliteCipherDriverPlugin_init OBJECT IMPORTED)
set_target_properties(Qt6::ASqliteCipherDriverPlugin_init PROPERTIES
    INTERFACE_LINK_LIBRARIES "$<LINK_ONLY:Qt6::Core>"
    _is_qt_plugin_init_target TRUE
)

foreach(A_ASQLITECIPHER_CONFIG_FILE IN LISTS A_ASQLITECIPHER_CONFIG_FILES)
    include("${A_ASQLITECIPHER_CONFIG_FILE}")
endforeach()

unset(A_ASQLITECIPHER_CONFIG_FILE)
unset(A_ASQLITECIPHER_CONFIG_FILES)
