// Host-only adapter for AOSP android-17.0.0_r1 vendor_boot_img_utils.cpp.
// The caller must pass a disposable copy as IMAGE; this program changes it in place.
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdio>

#include "vendor_boot_img_utils.h"

int main(int argc, char** argv) {
    using android::base::unique_fd;
    if (argc != 4 && argc != 5) {
        std::fprintf(stderr, "usage: %s IMAGE RAMDISK_NAME NEW_RAMDISK [NEW_DTB]\n", argv[0]);
        return 2;
    }
    unique_fd image(open(argv[1], O_RDWR | O_CLOEXEC));
    unique_fd ramdisk(open(argv[3], O_RDONLY | O_CLOEXEC));
    unique_fd dtb(argc == 5 ? open(argv[4], O_RDONLY | O_CLOEXEC) : -1);
    struct stat image_stat {}, ramdisk_stat {}, dtb_stat {};
    if (fstat(image.get(), &image_stat) || fstat(ramdisk.get(), &ramdisk_stat) ||
        (argc == 5 && fstat(dtb.get(), &dtb_stat))) {
        std::perror("fixture inputs");
        return 2;
    }
    if (!S_ISREG(image_stat.st_mode) || !S_ISREG(ramdisk_stat.st_mode) ||
        (argc == 5 && !S_ISREG(dtb_stat.st_mode))) {
        std::fprintf(stderr, "reference inputs must be regular fixture files\n");
        return 2;
    }
    auto result = replace_vendor_ramdisk(image, image_stat.st_size, argv[2], ramdisk,
                                         ramdisk_stat.st_size, dtb, dtb_stat.st_size);
    if (!result.ok()) {
        std::fprintf(stderr, "%s\n", result.error().message().c_str());
        return 1;
    }
    return 0;
}
