SUMMARY = "UIO Setup Script for Hardware Firewall"
DESCRIPTION = "Simple script to load UIO modules and set permissions"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

SRC_URI = "file://uio-setup"

S = "${WORKDIR}"

INITSCRIPT_NAME = "uio-setup"
INITSCRIPT_PARAMS = "start 99 5 ."

inherit update-rc.d

do_install() {
    install -d ${D}${sysconfdir}/init.d
    install -m 0755 ${WORKDIR}/uio-setup ${D}${sysconfdir}/init.d/uio-setup
}

FILES:${PN} = "${sysconfdir}/init.d/uio-setup"