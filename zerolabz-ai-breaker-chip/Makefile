CXX      ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude
SANFLAGS  = -std=c++20 -O1 -g -Wall -Wextra -Wpedantic -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude
LDFLAGS   = -pthread -lrt

.PHONY: all test asan daemon clean

all: test daemon

test:
	$(CXX) $(CXXFLAGS) src/zlb_breaker_chip.cpp tests/test_breaker_chip.cpp -o build_test_breaker -pthread
	./build_test_breaker

asan:
	$(CXX) $(SANFLAGS) src/zlb_breaker_chip.cpp tests/test_breaker_chip.cpp -o build_test_breaker_asan -pthread
	./build_test_breaker_asan

daemon:
	$(CXX) $(CXXFLAGS) src/zlb_breaker_chip.cpp src/breaker_daemon.cpp -o zlb-breaker-daemon $(LDFLAGS)

clean:
	rm -f build_test_breaker build_test_breaker_asan zlb-breaker-daemon
