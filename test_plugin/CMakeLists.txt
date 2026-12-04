find_package(Qt6 6.12 REQUIRED COMPONENTS Test)

set(A_NAME_TARGET asqlitecipher_test_plugin)

qt_add_executable(${A_NAME_TARGET}
	main.cpp
)

target_include_directories(${A_NAME_TARGET}
	PRIVATE
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/sqlite3>
)

target_compile_definitions(${A_NAME_TARGET}
	PRIVATE
		QT_DEPRECATED_WARNINGS
)

if(ANDROID)
	find_package(Qt6 6.12 REQUIRED COMPONENTS Gui)
	target_link_libraries(${A_NAME_TARGET} PRIVATE Qt6::Gui)
endif()

fASqliteCipherUsePlugin(${A_NAME_TARGET})

target_link_libraries(${A_NAME_TARGET}
	PRIVATE
		Qt6::Core
		Qt6::Sql
		Qt6::Test
		ASqliteCipher::Plugin
)

if(NOT CMAKE_CROSSCOMPILING)
	add_test(NAME ${A_NAME_TARGET} COMMAND ${A_NAME_TARGET})
endif()
