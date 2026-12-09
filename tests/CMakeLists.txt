# tests/CMakeLists.txt

set(SRCS
    "UnitTests.cpp"
    "LPsi_Tests.cpp"
    "ELPsi_Tests.cpp"
    "MELPsi_Tests.cpp"
    "Trapdoor_Tests.cpp"
    "Benchmark.cpp"
)


add_library(volePSI_Tests ${SRCS})

target_link_libraries(volePSI_Tests volePSI volePSI_malicious)

if(MSVC)
    target_compile_options(volePSI_Tests PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/std:c++${VOLE_PSI_STD_VER}>)
    #target_compile_options(libOTe PRIVATE -openmp:experimental)
else()
    target_compile_options(volePSI_Tests PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-std=c++${VOLE_PSI_STD_VER}>)
endif()