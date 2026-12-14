cmake_minimum_required(VERSION 3.5.0)
project(gadgetsim)
add_library(gadgetsim SHARED gadgetsim.cpp)
target_link_libraries(gadgetsim PUBLIC libace_napi.z.so)
