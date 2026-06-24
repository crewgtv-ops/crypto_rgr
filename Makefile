CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17 -fPIC
LDFLAGS = -ldl

TARGET = main
LIBS = libatbash.so libgronsfeld.so

all: $(TARGET) $(LIBS)

$(TARGET): main.cpp
	$(CXX) $(CXXFLAGS) main.cpp -o $(TARGET) $(LDFLAGS)

libatbash.so: atbash.cpp
	$(CXX) $(CXXFLAGS) -shared atbash.cpp -o libatbash.so

libgronsfeld.so: gronsfeld.cpp
	$(CXX) $(CXXFLAGS) -shared gronsfeld.cpp -o libgronsfeld.so

clean:
	rm -f $(TARGET) $(LIBS)