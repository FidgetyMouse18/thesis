#
# This file is the hw-firewall recipe.
# AXI4-Lite hardware firewall with dynamic rule management
#

SUMMARY = "Hardware Firewall with Dynamic Rule Configuration"
DESCRIPTION = "AXI4-Lite hardware firewall with command-line rule management. \
Provides deterministic packet processing, dynamic rule configuration, and complete hardware register control."
SECTION = "PETALINUX/apps"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

# No additional runtime dependencies needed

SRC_URI = "file://hw-firewall.c \
           file://Makefile \
           file://README.md \
           file://fw-daemon \
          "

S = "${WORKDIR}"

do_compile() {
    oe_runmake
}

do_install() {
    install -d ${D}${bindir}
    install -m 0755 hw-firewall ${D}${bindir}
    
    # Install daemon control script
    install -m 0755 fw-daemon ${D}${bindir}
    
    # Create log directory
    install -d ${D}/var/log
    
    # Install README for usage instructions
    install -d ${D}${datadir}/doc/hw-firewall
    install -m 0644 README.md ${D}${datadir}/doc/hw-firewall/
}

FILES_${PN} += "${datadir}/doc/hw-firewall/* \
                /var/log \
               "