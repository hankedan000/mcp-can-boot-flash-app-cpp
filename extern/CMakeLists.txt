# add argument parsing library, but don't include it in the 'all' target.
# this prevents it from installing its artifacts ruing `make install`.
add_subdirectory(argparse EXCLUDE_FROM_ALL)

# add header-only library target for tqdm (a progress bar library)
add_library(cpptqdm INTERFACE)
target_include_directories(cpptqdm INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/cpptqdm)
