FILESEXTRAPATHS:prepend := "${THISDIR}/files:"

# Force include bitstream by adding fpga-overlay machine feature
MACHINE_FEATURES:append = " fpga-overlay"

# Override BIF_BITSTREAM_ATTR to ensure bitstream is included
BIF_BITSTREAM_ATTR = "bitstream"

# Rebuild the partition attribute string to include bitstream  
BIF_PARTITION_ATTR = "${BIF_FSBL_ATTR} ${BIF_BITSTREAM_ATTR} ${BIF_SSBL_ATTR} ${BIF_DEVICETREE_ATTR}"

# For Zynq, bitstream doesn't need special attributes (unlike ZynqMP)
# Just specify the image path and dependency
BIF_PARTITION_IMAGE[bitstream] = "${DEPLOY_DIR_IMAGE}/download-${MACHINE}.bit"
BIF_PARTITION_DEPENDS[bitstream] = "virtual/bitstream:do_deploy"