#
# This file is the @appname@ recipe.
#

SUMMARY = "Simple @appname@ to use fpgamanager class"
SECTION = "PETALINUX/apps"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

inherit fpgamanager_custom

SRC_URI = "file://pl.dtsi \
	file://system.bit \
	file://shell.json \
	"

S = "${WORKDIR}"
