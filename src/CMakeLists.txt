add_executable(mcp-can-boot-flasher
	flash-app.cpp)
target_link_libraries(mcp-can-boot-flasher
	argparse::argparse
	cpptqdm)

install(TARGETS mcp-can-boot-flasher)
