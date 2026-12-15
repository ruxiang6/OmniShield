cmake_minimum_required(VERSION 3.5.0)
project(napidemo)
add_library(napidemo SHARED napi_init.cpp)
target_link_libraries(napidemo PUBLIC libace_napi.z.so)
