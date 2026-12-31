from conan import ConanFile
from conan.tools.cmake import CMake, CMakeDeps, CMakeToolchain, cmake_layout
from conan.tools.build import check_min_cppstd


class AnonSessionConan(ConanFile):
    name = "anonsession"
    version = "0.3.2"
    license = "MIT"
    url = "https://github.com/bytewaveco/anonsession-sdk"
    homepage = "https://anonsession.com"
    description = (
        "Official AnonSession C++20 SDK for anonymous sessions, zero-hop JWKS "
        "verification (ES256, RS256, ML-DSA-44, ML-DSA-65), Proof-of-Work, "
        "webhooks, and atomic account claims."
    )
    topics = ("auth", "jwt", "jwks", "anonymous-sessions", "ml-dsa", "pqc")
    package_type = "library"
    settings = "os", "compiler", "build_type", "arch"
    options = {
        "shared": [True, False],
        "fPIC": [True, False],
    }
    default_options = {
        "shared": False,
        "fPIC": True,
    }
    exports_sources = (
        "CMakeLists.txt",
        "LICENSE",
        "README.md",
        "cmake/*",
        "include/*",
        "src/*",
        "tests/*",
    )

    def config_options(self):
        if self.settings.os == "Windows":
            self.options.rm_safe("fPIC")

    def configure(self):
        if self.options.shared:
            self.options.rm_safe("fPIC")

    def validate(self):
        check_min_cppstd(self, 20)

    def requirements(self):
        # libcurl in Conan Center requires OpenSSL 3.
        self.requires("openssl/[>=3.0 <4]")
        self.requires("libcurl/[>=7.80 <9]")
        self.requires("nlohmann_json/3.11.3", transitive_headers=True)

    def layout(self):
        cmake_layout(self)

    def generate(self):
        tc = CMakeToolchain(self)
        tc.variables["ANONSESSION_BUILD_TESTS"] = not self.conf.get(
            "tools.build:skip_test", default=False, check_type=bool
        )
        tc.generate()
        deps = CMakeDeps(self)
        deps.generate()

    def build(self):
        cmake = CMake(self)
        cmake.configure()
        cmake.build()
        if not self.conf.get("tools.build:skip_test", default=False, check_type=bool):
            cmake.test()

    def package(self):
        cmake = CMake(self)
        cmake.install()

    def package_info(self):
        self.cpp_info.set_property("cmake_file_name", "anonsession")
        self.cpp_info.set_property("cmake_target_name", "anonsession::anonsession")
        self.cpp_info.libs = ["anonsession"]
        self.cpp_info.requires = [
            "openssl::crypto",
            "libcurl::curl",
            "nlohmann_json::nlohmann_json",
        ]
