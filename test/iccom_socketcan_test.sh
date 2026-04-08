#!/bin/sh
set -e

check_iccom_socketcan_driver_inserted() {
    dmesg | grep "probing an iccom CAN platform device"

    echo "iccom_socketcan_test_module_inserted.shell.tests: PASS"
}

# Checks if the Iccom SocketCAN device is created according to the
# description in the Device Tree
check_iccom_socketcan_created() {
    local CAN_DEV_NAME="can0"
    if [ -L "/sys/class/net/${CAN_DEV_NAME}" ]; then true; else {
        echo "Failed to find the /sys/class/net/${CAN_DEV_NAME} device."
        false;
    } fi

    echo "iccom_socketcan_test_creation.shell.tests: PASS"
}
