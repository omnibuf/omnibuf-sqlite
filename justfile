# List available recipes
default:
    @just --list

# Configure CMake Release build directory
configure:
    cmake -B build -DCMAKE_BUILD_TYPE=Release

# Build the loadable SQLite extension and C++ unit tests
build: configure
    cmake --build build -j

# Run C++ unit tests and end-to-end SQLite CLI integration tests
test: build
    ctest --test-dir build --output-on-failure
    ./tests/sql_e2e_test.sh build

# Run 100k-row SQLite benchmark vs json_extract and jsonb_extract
bench: build
    python3 tests/bench.py build

# Full continuous integration gate
ci:
    cmake -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build --clean-first -j
    ctest --test-dir build --output-on-failure
    ./tests/sql_e2e_test.sh build
