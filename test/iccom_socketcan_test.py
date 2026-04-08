import re
from time import sleep
import serial
import os
import subprocess
import struct
import errno

from sysfs import *
from iccom_testenv import *
from iccom_skif import *
from general_test import *
from iccom import *
from iccom_test import *
import stat
import fcntl # for ioctl
import socket # for socket

from kernel_utils import KernelUtils

##################################################################################### BEGIN
# Defines ICCom SocketCAN
class IccomSocketCan:
    def __init__(self, iccom_dev_name, iccom_ctl_ch, iccom_data_ch, iccom_test_env, read_timeout_s = 0.5):
        self.iccom_dev_name = iccom_dev_name
        self.iccom_ctl_ch = iccom_ctl_ch
        self.iccom_data_ch = iccom_data_ch
        self.read_timeout_s = read_timeout_s
        self.iccom_te = iccom_test_env
        self._ifname = None

        ### The constants section ###

        self.CAN_CTL_EV = 1
        self.CAN_CTL_CMD = 2
        self.CAN_CTL_CMD_RES = 3

        self.CAN_CTL_CMD_TURN_ON = 1
        self.CAN_CTL_CMD_TURN_OFF = 2

        self.CAN_CTL_CMD_RES_SUCCESS = 0

        self.CAN_CTL_EV_TX_CONFIRM = 1
        self.CAN_CTL_EV_ERR = 2

        ### The constants section END ###

        self.ic = IccomProc()
        self.ic.set_ch_handler(self.iccom_ctl_ch, self.can_backend_ctl_ch_handler)
        self.ic.set_ch_handler(self.iccom_data_ch, self.can_backend_data_ch_handler)
        self.ctl_msg_counter = 0
        self.data_msg_counter = 0

        # https://docs.python.org/3/library/struct.html
        # '=I' -> native unsigned int (4 bytes)
        # B -> unsigned char
        # 3x -> 3 padding bytes
        # 8s -> 8 bytes (useful)
        self.can_frame_fmt = "=IB3x8s"
        self.be_can_frame_fmt = ">IB3x8s"
        self.can_frame_size = struct.calcsize(self.can_frame_fmt)

    def sysfs_dev_dir(self):
        return "/sys/bus/platform/devices/iccom_can.%s:%d:%d" % (
                    self.iccom_dev_name, self.iccom_ctl_ch, self.iccom_data_ch)

    def sysfs_device_dir(self):
        return "/sys/devices/platform/iccom_can.%s:%d:%d" % (
                    self.iccom_dev_name, self.iccom_ctl_ch, self.iccom_data_ch)

    def sysfs_class_dir(self):
        return "/sys/class/iccom_can"

    # RETURNS: the can network interface name.
    #       EXAMPLE: "can0"
    def ifname(self):
        if self._ifname is None:
            self._ifname = os.listdir(self.sysfs_device_dir() + "/net")[0]
        return self._ifname

    # Sysfs dir of our network CAN device
    def sysfs_network_dev_dir(self):
        return self.sysfs_device_dir() + "/net/" + self.ifname()

    def print_sysfs_dev_layout(self):
        print("------------------------- %s:" % (self.sysfs_device_dir(),))
        os.system("ls -al %s" % (self.sysfs_device_dir(),))
        print("------------------------- end (%s)" % (self.sysfs_device_dir(),))
        print("------------------------- %s:" % (self.sysfs_device_dir() + "/net",))
        os.system("ls -al %s" % (self.sysfs_device_dir() + "/net",))
        print("------------------------- end (%s)" % (self.sysfs_device_dir() + "/net",))
        print("------------------------- %s:" % (self.sysfs_device_dir() + "/net/" + self.ifname(),))
        os.system("ls -al %s" % (self.sysfs_device_dir() + "/net/" + self.ifname(),))
        print("------------------------- end (%s)" % (self.sysfs_device_dir() + "/net/" + self.ifname(),))
        print("------------------------- %s:" % (self.sysfs_class_dir(),))
        os.system("ls -al %s" % (self.sysfs_class_dir(),))
        print("------------------------- end (%s)" % (self.sysfs_device_dir() + "/net/" + self.ifname(),))

    def get_drop_echo_tx_frame_after_msec(self):
        #  Path example:
        #   /sys/devices/platform/iccom_can.iccom.0:1624:2033/net/can0/drop_echo_tx_frame_after_msec
        fname = self.sysfs_network_dev_dir() + "/drop_echo_tx_frame_after_msec"
        return int(read_sysfs_file(fname, None).splitlines()[0])

    def get_cmd_timeout_msec(self):
        #  Path example:
        #   /sys/devices/platform/iccom_can.iccom.0:1624:2033/net/can0/cmd_timeout_msec
        fname = self.sysfs_network_dev_dir() + "/cmd_timeout_msec"
        return int(read_sysfs_file(fname, None).splitlines()[0])

    def set_drop_echo_tx_frame_after_msec(self, val_msec):
        #  Path example:
        #   /sys/devices/platform/iccom_can.iccom.0:1624:2033/net/can0/drop_echo_tx_frame_after_msec
        fname = self.sysfs_network_dev_dir() + "/drop_echo_tx_frame_after_msec"
        write_sysfs_file(fname, str(val_msec), None)

        if (val_msec != self.get_drop_echo_tx_frame_after_msec()):
            raise RuntimeError("failed to set drop_echo_tx_frame_after_msec to %d [msec]"
                                % (val_msec,))

    def set_cmd_timeout_msec(self, val_msec):
        #  Path example:
        #   /sys/devices/platform/iccom_can.iccom.0:1624:2033/net/can0/cmd_timeout_msec
        fname = self.sysfs_network_dev_dir() + "/cmd_timeout_msec"
        write_sysfs_file(fname, str(val_msec), None)

        if (val_msec != self.get_cmd_timeout_msec()):
            raise RuntimeError("failed to set cmd_timeout_msec to %d [msec]"
                                % (val_msec,))

    # Statistics dict from the network dev sysfs data
    def get_statistics(self):
        statistics_path = self.sysfs_network_dev_dir() + "/statistics"
        s_str = ""
        stat = {}

        def get_val(key):
            with open(statistics_path + "/" + key, 'r', encoding="utf-8") as f:
                stat[key]= int(f.read())

        for k in ["rx_packets", "rx_bytes", "rx_errors", "tx_packets"
                , "tx_bytes", "tx_errors", "tx_dropped"]:
            get_val(k)

        return stat
    
    def print_statistics(self):
        stat = self.get_statistics()
        print("ICCom SocketCAN %s statistics:\n%s"
                % (self.ifname(), str(stat)))

    # Due to not-sending trailing 0s we have less data
    # on-iccom-wire than the actual CAN frame.
    def get_effective_on_wire_len(self, can_frame):
        # we don't send trailing 0s to backend
        actual_len = len(can_frame)
        for e_off in range(len(can_frame)):
            if can_frame[len(can_frame) - 1 - e_off] != 0:
                actual_len = len(can_frame) - e_off

        map = {
            0: 2
            , 1: 2
            , 2: 2
            , 3: 4
            , 4: 4
            , 5: 5
            , 6: 8
            , 7: 8
            , 8: 8
            , 9: 9
            , 10: 10
            , 11: 11
            , 12: 12
            , 13: 13
            , 14: 14
            , 15: 15
            , 16: 16
        }

        return map[actual_len]

    def can_cmd_byte_data(self, cmd_type, cmd_seq_id, param):
        return bytearray([self.CAN_CTL_CMD, cmd_seq_id, cmd_type, param])

    def can_cmd_res_byte_data(self, cmd_type, cmd_seq_id, response):
        return bytearray([self.CAN_CTL_CMD_RES, cmd_seq_id, cmd_type, response])

    def can_ev_byte_data(self, ev_type, packages_confirmed_count):
        return bytearray([self.CAN_CTL_EV, ev_type, packages_confirmed_count, 0])

    # Default handler for the messages received on the backend endpoint side.
    def can_backend_ctl_ch_handler(self, channel, msg):

        print("@@@@@@@@ GOT THE CTL DATA FROM FRONTEND ICCOM %s" % (str(msg),))

        if (len(msg) < 4):
            raise Exception("Control message length is less than 4 bytes: %d" % (len(msg),))
        
        msg_type = msg[0]

        if (msg_type == self.CAN_CTL_CMD):
            cmd_seq_id = msg[1]
            cmd = msg[2]
            cmd_arg = msg[3]

            # default handler: confirm all commands
            self.ic.send_msg(self.iccom_ctl_ch
                    , self.can_cmd_res_byte_data(cmd, cmd_seq_id, self.CAN_CTL_CMD_RES_SUCCESS))

            self.ctl_msg_counter += 1

    # Default handler for the messages received on the backend endpoint side.
    def can_backend_data_ch_handler(self, channel, msg):

        print("@@@@@@@@ GOT THE DATA FROM FRONTEND ICCOM %s" % (str(msg),))

        # confirm the reception of the messages
        # NOTE: in production this needs to be made in blocks of multiple
        #       packages (say, confirm 128 packages with one event)
        self.ic.send_msg(self.iccom_ctl_ch
            , self.can_ev_byte_data(self.CAN_CTL_EV_TX_CONFIRM, 1))

        self.data_msg_counter += 1

    # Runs the default backend interaction between ICCom-stack-under-test
    # and the remote backend (which is simulated by this script).
    def run_backend_interaction(self):
        to_send_out = self.ic.get_curr_out()

        self.ctl_msg_counter = 0
        success = False
        while (self.ic.has_data_to_send()
                    or (self.ctl_msg_counter == 0)
                    or (self.ic.get_curr_frame_type() == "ack")):
            # actual wire xfer
            incoming_data = wire_xfer(self.iccom_te.test_transport_name(), to_send_out, None, None)
            to_send_out = self.ic.process_xfer(incoming_data)
            sleep(0.1)


    # Brings the CAN network IF to UP state
    # * device should be available already
    # * iccom fd test transport shall be ready
    def bring_if_up(self):
        print("------------- BRINGUP IF %s --------------" % (self.ifname()))

        # This is how it shall look in full-blown Linux distribution
        # but it doesn't work in Busybox. The implementation of this
        # is requires netlink sockets interaction with kernel for configuration
        # so, for now default values will be set from driver side, the rest
        # the real production system can handle.
        # $ ip link set can0 type can tq 125 prop-seg 6 phase-seg1 7 phase-seg2 2 sjw 1
        # $ ip link set can0 type can bitrate 125000
        # $ ip link set can0 type can up

        # see the: https://docs.kernel.org/networking/can.html
        print("network IF addr info for %s" % (self.ifname(),))
        os.system("ip addr show %s" % (self.ifname(),))

        up_if_process = subprocess.Popen(["busybox", "ip", "link", "set", self.ifname(), "up"])

        # Here the backend must read the data from ctl channel and ack it

        # check that remote end got the proper UP request from our side
        # TODO: add mask parameter to all transfer check routines, so the masked bytes are
        #       just ignored in comparison (like here below we actually don't care about
        #       the sequence ID number (the second byte of tranfer data))

        self.run_backend_interaction()

        res = up_if_process.wait(4000)

        if (res != 0):
            raise Exception("Failed to bring up IF %s, ip exit code: %d\n"
                            % (self.ifname(), res))

        print("------------- BRINGUP IF DONE --------------")

    # Brings the CAN network IF to DOWN state
    # * device should be available
    # * iccom fd test transport shall be available and ready
    def shut_if_down(self):
        print("------------- SHUT IF DOWN --------------")

        # bring down the net IF
        down_if_process = subprocess.Popen(["busybox", "ip", "link", "set", self.ifname(), "down"])

        self.run_backend_interaction()

        res = down_if_process.wait(4000)

        if (res != 0):
            raise Exception("Failed to shut down IF %s, ip exit code: %d\n"
                            % (self.ifname(), res))

        print("------------- SHUT IF DOWN DONE --------------")

    def __enter__(self):
        print("test script: creating CAN device: %s" % (self.sysfs_device_dir(),))

        file = self.sysfs_class_dir() + "/create_iccom_can"
        command = "%s:%d:%d" % (self.iccom_dev_name
                                , self.iccom_ctl_ch
                                , self.iccom_data_ch)
        write_sysfs_file(file, command, None)

        total_time_allowed = 2.0
        while (not os.path.exists(self.sysfs_dev_dir())):
            step = 0.050
            sleep(step)
            total_time_allowed -= step
            if (total_time_allowed < 0):
                 raise Exception(("failed to wait for '%s' ICCom SocketCAN dev file"
                                  " get created") % (self.sysfs_dev_dir(),))

        print_iccom_sysfs_listing()

        create_transport_device_RW_files(self.iccom_te.test_transport_name(), None)

        self.bring_if_up()

        print("------------------------- network devices:")
        os.system("ls -al /sys/class/net")
        print("------------------------- end (network devices)")

        print("------------- OPENING CAN SOCKET --------------")

        # https://docs.python.org/3/library/socket.html#socket.socket

        # domain, type, protocol
        print("Creating CAN raw socket and binding to %s" % (self.ifname(),))
        self.sock = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        self.sock.bind((self.ifname(),))

        print("------------- OPENING CAN SOCKET DONE --------------")

        return self

    def __exit__(self, exc_type, exc_value, traceback):

        self.print_sysfs_dev_layout()

        # Closing the opened CAN sockets
        self.sock.close()

        self.print_statistics()

        self.shut_if_down()

        delete_transport_device_RW_files(self.iccom_te.test_transport_name(), None)

        # now the business
        file = self.sysfs_class_dir() + "/remove_iccom_can"
        command = "%s:%d:%d" % (self.iccom_dev_name
                                , self.iccom_ctl_ch
                                , self.iccom_data_ch)
        write_sysfs_file(file, command, None)

        # and check that it worked
        total_time_allowed = 2.0
        while (os.path.exists(self.sysfs_dev_dir())):
            step = 0.050
            sleep(step)
            total_time_allowed -= step
            if (total_time_allowed < 0):
                 raise Exception(("failed to wait for '%s' ICCom SocketCAN dev file"
                                  " get removed") % (self.sysfs_dev_dir(),))

        print_iccom_sysfs_listing()

        print("------------------------- network devices:")
        os.system("ls -al /sys/class/net")
        print("------------------------- end (network devices)")

    # thanks to: https://docs.python.org/3/library/socket.html
    def build_can_frame(self, can_id, data):
        can_dlc = len(data)
        data = data.ljust(8, b'\x00')
        return struct.pack(self.can_frame_fmt, can_id, can_dlc, data)

    def build_big_endian_can_frame(self, can_id, data):
        can_dlc = len(data)
        data = data.ljust(8, b'\x00')
        return struct.pack(self.be_can_frame_fmt, can_id, can_dlc, data)

    # thanks to: https://docs.python.org/3/library/socket.html
    def dissect_can_frame(self, frame):
        can_id, can_dlc, data = struct.unpack(self.can_frame_fmt, frame)
        return (can_id, can_dlc, data[:can_dlc])

    def dissect_big_endian_can_frame(self, frame):
        can_id, can_dlc, data = struct.unpack(self.be_can_frame_fmt, frame)
        return (can_id, can_dlc, data[:can_dlc])

# Test to create the iccom socketcan device dynamically.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_socketcan and fd_test_transport
#       modules are inserted
def test_socketcan_create(params, get_test_info=False):
    
        if (get_test_info):
            return { "test_description": "create iccom socketcan using sysfs request"
                        "note, can be run only on kernel starting v6.9"
                     , "test_id": "socketcan_create"
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                          , params["iccom_ctl_ch"]
                          , params["iccom_data_ch"], te) as iccan:

                if not os.path.exists(iccan.sysfs_dev_dir()):
                    print_iccom_sysfs_listing() 
                    raise Exception("%s does NOT exist, while it should."
                                     % (iccan.sysfs_dev_dir(),))

# Test to create and then remove the iccom socketcan device dynamically
# for multiple times to check for hard leaks, or hard creation data races.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_socketcan and fd_test_transport
#       modules are inserted
def test_socketcan_create_remove_cycle(params, get_test_info=False):
    
        if (get_test_info):
            return { "test_description": "create and remove iccom socketcan"
                        " using sysfs request multiple times in a raw."
                        "Note, can be run only on kernel starting v6.9"
                     , "test_id": "socketcan_create_remove_cycle"
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            for i in range(params["cycles"] if "cycles" in params else 10):
                with IccomSocketCan(te.get_one_iccom_name()
                            , params["iccom_ctl_ch"]
                            , params["iccom_data_ch"], te) as iccan:

                    if not os.path.exists(iccan.sysfs_dev_dir()):
                        print_iccom_sysfs_listing() 
                        raise Exception("%s does NOT exist, while it should."
                                        % (iccan.sysfs_dev_dir(),))

# Test to create the iccom CAN device dynamically and write message from US to CAN bus.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_basic_write(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom CAN dev and write message"
                       " from US -> CAN bus"
                     , "test_id": "iccom_can_basic_write" 
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                def can_backend_data_ch_check_handler(channel, msg):
                    # NOTE: the can_id field in US is managed in native way
                    #       (native to the platform),
                    #       but the on-wire data is converted into the Big Endian
                    #       format. So we need to handle this discrepancy if
                    #       native != Big Endian.
                    be_fr = iccan.build_big_endian_can_frame(can_id, data)

                    # recover trailing 0s
                    msg = msg + bytearray((b'\x00') * ((len(be_fr) - len(msg)) if len(be_fr) > len(msg) else 0))

                    if msg != bytearray(be_fr):
                        raise Exception("Unexpected CAN frame from frontend:\n"
                                    " * expected: %s\n"
                                    " * got: %s\n"
                                    % (str(bytearray(be_fr)), str(msg)))
                    iccan.can_backend_data_ch_handler(channel, msg)
                                
                iccan.ic.set_ch_handler(iccan.iccom_data_ch, can_backend_data_ch_check_handler)

                orig_stat = iccan.get_statistics()

                data = b'\x01\x02\x03'
                can_id = 0x01
                fr = iccan.build_can_frame(can_id, data)

                iccan.sock.send(fr)

                to_send_out = iccan.ic.get_curr_out()

                # The communication cycle for backend-fronend interaction
                iccan.data_msg_counter = 0
                success = False
                while (iccan.ic.has_data_to_send()
                            or (iccan.data_msg_counter == 0)
                            or (iccan.ic.get_curr_frame_type() == "ack")):
                    # actual wire xfer
                    incoming_data = wire_xfer(te.test_transport_name(), to_send_out, None, None)
                    to_send_out = iccan.ic.process_xfer(incoming_data)
                    sleep(0.1)

                stat = iccan.get_statistics()
                if stat["tx_packets"] != orig_stat["tx_packets"] + 1:
                    raise Exception("Unexpected count of TX packages: %d,"
                                    " while %d is expected"
                                    % (stat["tx_packets"], orig_stat["tx_packets"] + 1))
                if stat["tx_bytes"] != orig_stat["tx_bytes"] + len(data):
                    raise Exception("Unexpected count of TX bytes: %d,"
                                    " while %d is expected"
                                    % (stat["tx_bytes"], orig_stat["tx_bytes"] + len(data)))

# Test to create the iccom CAN device dynamically and write multiple
# messages from US to CAN bus.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_multiple_write(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom can dev and write multiple"
                       " messages from US -> CAN bus"
                     , "test_id": "iccom_can_multiple_write" 
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                main_data = b'\x01\x02\x03\x04\x05\x06\x07\x08'

                def can_backend_data_ch_check_handler(channel, msg):
                    # NOTE: the can_id field in US is managed in native way
                    #       (native to the platform),
                    #       but the on-wire data is converted into the Big Endian
                    #       format. So we need to handle this discrepancy if
                    #       native != Big Endian.
                    be_fr = iccan.build_big_endian_can_frame(can_id, data)

                    # recover trailing 0s
                    msg = msg + bytearray((b'\x00') * ((len(be_fr) - len(msg)) if len(be_fr) > len(msg) else 0))

                    if msg != bytearray(be_fr):
                        raise Exception("Unexpected CAN frame from frontend:\n"
                                    " * expected: %s\n"
                                    " * got: %s\n"
                                    % (str(bytearray(be_fr)), str(msg)))
                    iccan.can_backend_data_ch_handler(channel, msg)
                                
                iccan.ic.set_ch_handler(iccan.iccom_data_ch, can_backend_data_ch_check_handler)
 
                for L in range(1, len(main_data)):

                    orig_stat = iccan.get_statistics()

                    data = main_data[:L]
                    can_id = 0x20 + L
                    fr = iccan.build_can_frame(can_id, data)

                    iccan.sock.send(fr)

                    to_send_out = iccan.ic.get_curr_out()

                    # The communication cycle for backend-fronend interaction
                    iccan.data_msg_counter = 0
                    success = False
                    while (iccan.ic.has_data_to_send()
                                or (iccan.data_msg_counter == 0)
                                or (iccan.ic.get_curr_frame_type() == "ack")):
                        # actual wire xfer
                        incoming_data = wire_xfer(te.test_transport_name(), to_send_out, None, None)
                        to_send_out = iccan.ic.process_xfer(incoming_data)
                        sleep(0.1)

                    stat = iccan.get_statistics()
                    if stat["tx_packets"] != orig_stat["tx_packets"] + 1:
                        raise Exception("Unexpected count of TX packages: %d,"
                                        " while %d is expected"
                                        % (stat["tx_packets"], orig_stat["tx_packets"] + 1))
                    if stat["tx_bytes"] != orig_stat["tx_bytes"] + len(data):
                        raise Exception("Unexpected count of TX bytes: %d,"
                                        " while %d is expected"
                                        % (stat["tx_bytes"], orig_stat["tx_bytes"] + len(data)))

# Test to create the iccom CAN device dynamically and get a single CAN message
# from "backend".
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_basic_read(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom CAN dev and read message"
                     , "test_id":  (params["test_id"] if "test_id" in params
                                   else "socketcan_basic_read")
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                orig_stat = iccan.get_statistics()

                data = b'\x0a\x0b\x0c'
                can_id = 0x01

                be_fr = iccan.build_big_endian_can_frame(can_id, data)
                fr = iccan.build_can_frame(can_id, data)

                # sending data from backend to frontend
                iccan.ic.send_msg(params["iccom_data_ch"], be_fr)
                
                to_send_out = iccan.ic.get_curr_out()

                # The communication cycle for backend-fronend interaction
                success = False
                while (iccan.ic.has_data_to_send()
                            or (iccan.ic.get_curr_frame_type() == "ack")):
                    # actual wire xfer
                    incoming_data = wire_xfer(te.test_transport_name(), to_send_out, None, None)
                    to_send_out = iccan.ic.process_xfer(incoming_data)
                    sleep(0.1)

                sleep(0.1)

                # the data shall be there
                read_fr, addr = iccan.sock.recvfrom(iccan.can_frame_size, socket.MSG_DONTWAIT)

                # we don't compare frames directly, cause padding bytes of a frame coming
                # have a random data in them
                read_can_id, read_data_size, read_data = iccan.dissect_can_frame(read_fr)

                if (len(data) != read_data_size):
                    raise Exception("Unexpected RX data size on can IF %s:\n"
                                    "* expected: %d bytes\n"
                                    "* received: %d bytes\n"
                                    % (iccan.ifname(), len(data), read_data_size))
                if (data != read_data):
                    raise Exception("Unexpected RX data on can IF %s:\n"
                                    "* expected: %s\n"
                                    "* received: %s\n"
                                    % (iccan.ifname(), str(data), str(read_data)))
                if (can_id != read_can_id):
                    raise Exception("Unexpected RX data CAN ID on can IF %s:\n"
                                    "* expected: 0x%x\n"
                                    "* received: 0x%x\n"
                                    % (iccan.ifname(), can_id, read_can_id))

                stat = iccan.get_statistics()
                if stat["rx_packets"] != orig_stat["rx_packets"] + 1:
                    raise Exception("Unexpected count of RX packages: %d,"
                                    " while %d is expected"
                                    % (stat["rx_packets"], orig_stat["rx_packets"] + 1))
                if stat["rx_bytes"] != orig_stat["rx_bytes"] + len(data):
                    raise Exception("Unexpected count of RX bytes: %d,"
                                    " while %d is expected"
                                    % (stat["rx_bytes"], orig_stat["rx_bytes"] + len(data)))

# Test to create the iccom CAN device dynamically and get multiple frames
# from "backend".
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_multiple_read(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom CAN dev and read multiple messages"
                     , "test_id":  (params["test_id"] if "test_id" in params
                                   else "socketcan_multiple_read")
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                base_data = b'\xa1\xa2\xa3\xa4\xa5\xa6\xa7\xa8'

                for L in range(1, len(base_data)):

                    data = base_data[:L]

                    orig_stat = iccan.get_statistics()

                    can_id = 0x01

                    be_fr = iccan.build_big_endian_can_frame(can_id, data)
                    fr = iccan.build_can_frame(can_id, data)

                    # sending data from backend to frontend
                    iccan.ic.send_msg(params["iccom_data_ch"], be_fr)
                    
                    to_send_out = iccan.ic.get_curr_out()

                    # The communication cycle for backend-fronend interaction
                    success = False
                    while (iccan.ic.has_data_to_send()
                                or (iccan.ic.get_curr_frame_type() == "ack")):
                        # actual wire xfer
                        incoming_data = wire_xfer(te.test_transport_name(), to_send_out, None, None)
                        to_send_out = iccan.ic.process_xfer(incoming_data)
                        sleep(0.1)

                    sleep(0.1)

                    # the data shall be there
                    read_fr, addr = iccan.sock.recvfrom(iccan.can_frame_size, socket.MSG_DONTWAIT)

                    # we don't compare frames directly, cause padding bytes of a frame coming
                    # have a random data in them
                    read_can_id, read_data_size, read_data = iccan.dissect_can_frame(read_fr)

                    if (len(data) != read_data_size):
                        raise Exception("Unexpected RX data size on can IF %s:\n"
                                        "* expected: %d bytes\n"
                                        "* received: %d bytes\n"
                                        % (iccan.ifname(), len(data), read_data_size))
                    if (data != read_data):
                        raise Exception("Unexpected RX data on can IF %s:\n"
                                        "* expected: %s\n"
                                        "* received: %s\n"
                                        % (iccan.ifname(), str(data), str(read_data)))
                    if (can_id != read_can_id):
                        raise Exception("Unexpected RX data CAN ID on can IF %s:\n"
                                        "* expected: 0x%x\n"
                                        "* received: 0x%x\n"
                                        % (iccan.ifname(), can_id, read_can_id))

                    stat = iccan.get_statistics()
                    if stat["rx_packets"] != orig_stat["rx_packets"] + 1:
                        raise Exception("Unexpected count of RX packages: %d,"
                                        " while %d is expected"
                                        % (stat["rx_packets"], orig_stat["rx_packets"] + 1))
                    if stat["rx_bytes"] != orig_stat["rx_bytes"] + len(data):
                        raise Exception("Unexpected count of RX bytes: %d,"
                                        " while %d is expected"
                                        % (stat["rx_bytes"], orig_stat["rx_bytes"] + len(data)))

# Test to create the iccom CAN device dynamically and intensively read/write data.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_intensive_io(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom can dev and run multiple r/w ops on socket"
                     , "test_id":  (params["test_id"] if "test_id" in params
                                   else "iccom_can_intensive_io")
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                # first byte: the package sequential number
                # 
                base_data = b'\x01\x02\x03\x04\x05\x06\x07'

                global total_rx_msgs_backend
                global total_rx_msgs_confirmed_backend
                global total_rx_bytes_backend
                global total_tx_bytes_backend
                global total_tx_msgs_backend

                global total_rx_msgs_frontend
                global total_rx_bytes_frontend
                global total_tx_msgs_frontend
                global total_tx_bytes_frontend

                total_rx_msgs_backend = 0
                total_rx_msgs_confirmed_backend = 0
                total_rx_bytes_backend = 0
                total_tx_bytes_backend = 0
                total_tx_msgs_backend = 0

                total_rx_msgs_frontend = 0
                total_rx_bytes_frontend = 0
                total_tx_msgs_frontend = 0
                total_tx_bytes_frontend = 0

                # for this test we need to enlarge the response times, cause in the
                # test setup everything is significantly slower than in the production
                TX_TIMEOUT = params["tx_timeout_msec"] if "tx_timeout_msec" in params else 5000
                iccan.set_drop_echo_tx_frame_after_msec(TX_TIMEOUT)

                ITERATIONS = params["packets_count"] if "packets_count" in params else 1<<11

                EXPECTED_NO_TX_ERRORS = (params["expected_no_tx_errors"]
                                         if "expected_no_tx_errors" in params else True)

                REPORT_INTERVAL = 100

                frontend_send_done = False

                # frame test data and its length predefined by iteration
                def build_data(iteration):
                    data_L = (iteration % 8) + 1
                    eff_data = base_data[:(data_L - 1)]
                    return bytearray([iteration % 0x100, ] + [ ((c + iteration) % 0x100) for c in eff_data ])

                def build_can_id(iteration):
                    return iteration % 0x100

                def build_confirm_size(iteration):
                    return ((iteration % 10) >> 1) if iteration % 10 >= 5 else 0

                def can_backend_data_ch_check_handler(channel, msg):
                    global total_rx_msgs_backend
                    global total_rx_msgs_confirmed_backend
                    global total_rx_bytes_backend
                    global total_tx_bytes_backend
                    global total_tx_msgs_backend

                    global total_rx_msgs_frontend
                    global total_rx_bytes_frontend
                    global total_tx_msgs_frontend
                    global total_tx_bytes_frontend

                    # recover trailing 0s
                    FFS = iccan.can_frame_size
                    msg = msg + bytearray((b'\x00') * ((FFS - len(msg)) if FFS > len(msg) else 0))

                    # NOTE: the can_id field in US is managed in native way
                    #       (native to the platform),
                    #       but the on-wire data is converted into the Big Endian
                    #       format. So we need to handle this discrepancy if
                    #       native != Big Endian.
                    can_id, can_dlc, can_data = iccan.dissect_big_endian_can_frame(msg)
                    
                    it = total_rx_msgs_backend

                    exp_can_id = build_can_id(it)
                    exp_can_data = build_data(it)

                    if can_id != exp_can_id:
                        raise Exception("Unexpected CAN frame ID from frontend:\n"
                                    " * expected: %d\n"
                                    " * got: %d\n"
                                    " RX ON-WIRE FRAME: %s" % (exp_can_id, can_id, str(msg)))

                    if can_dlc != len(exp_can_data):
                        raise Exception("Unexpected CAN frame data length from frontend:\n"
                                    " * expected: %d\n"
                                    " * got: %d\n"
                                    " RX ON-WIRE FRAME: %s" % (len(exp_can_data), can_dlc, str(msg)))
                    
                    if can_data != exp_can_data:
                        raise Exception("Unexpected CAN frame data from frontend:\n"
                                    " * expected: %s\n"
                                    " * got: %s\n"
                                    " RX ON-WIRE FRAME: %s" % (str(exp_can_data), str(can_data), str(msg)))

                    # simulation of some multiple confirmations
                    max_confirm = total_rx_msgs_backend - total_rx_msgs_confirmed_backend + 1
                    confirm_count = min(max_confirm, build_confirm_size(it))

                    # on last CAN msg we have to confirm everything left
                    if it == ITERATIONS - 1:
                        confirm_count = max_confirm

                    if confirm_count > 0:
                        iccan.ic.send_msg(iccan.iccom_ctl_ch
                            , iccan.can_ev_byte_data(iccan.CAN_CTL_EV_TX_CONFIRM, confirm_count))
                    
                    iccan.data_msg_counter += 1
                    total_rx_msgs_backend += 1
                    total_rx_msgs_confirmed_backend += confirm_count
                    total_rx_bytes_backend += can_dlc

                    if (total_rx_msgs_backend % REPORT_INTERVAL == 0):
                        print("bk_rx: %d pkts" % (total_rx_msgs_backend,))
                                
                iccan.ic.set_ch_handler(iccan.iccom_data_ch, can_backend_data_ch_check_handler)
 
                orig_stat = iccan.get_statistics()



                def backend_tx_thread():
                    global total_rx_msgs_backend
                    global total_rx_msgs_confirmed_backend
                    global total_rx_bytes_backend
                    global total_tx_bytes_backend
                    global total_tx_msgs_backend

                    global total_rx_msgs_frontend
                    global total_rx_bytes_frontend
                    global total_tx_msgs_frontend
                    global total_tx_bytes_frontend

                    # preparing everything to be sent from backend to frontend
                    for it in range(ITERATIONS):
                        # Limit it, so the TX confirmations have a chance to
                        # jump earlier, instead of into the last car of a long
                        # TX train. Earlier confirmations => less TX confirmation
                        # timeouts => less TX failures declared.
                        while (iccan.ic.tx_queue_size() > 4):
                            sleep(0.1)
                        tx_data = build_data(it)
                        be_fr = iccan.build_big_endian_can_frame(build_can_id(it), tx_data)
                        iccan.ic.send_msg(params["iccom_data_ch"], be_fr)

                        total_tx_bytes_backend += len(tx_data)
                        total_tx_msgs_backend += 1

                        if (it % REPORT_INTERVAL == 0):
                            print("bk_tx: %d pkts, BK TX queue size : %d" % (it, iccan.ic.tx_queue_size()))

                    print("backend tx thread exiting")
 
                # communication thread
                def iccom_thread():
                    to_send_out = iccan.ic.get_curr_out()

                    cycle = 0
                    while (iccan.ic.has_data_to_send()
                                or iccan.ic.latest_ok_empty_pkgs_count() < 20
                                or (iccan.ic.get_curr_frame_type() == "ack")
                                or (not frontend_send_done)):
                        cycle += 1
                        # actual wire xfer
                        incoming_data = wire_xfer(te.test_transport_name(), to_send_out, None, None)
                        to_send_out = iccan.ic.process_xfer(incoming_data)
                        if (cycle % REPORT_INTERVAL == 0):
                            print("ic: cycle: %d, last empty cnt: %d, fr type: %s, bk has data: %s, frontend TX done: %s"
                                    % (cycle, iccan.ic.latest_ok_empty_pkgs_count()
                                        , iccan.ic.get_curr_frame_type()
                                        , "YES" if iccan.ic.has_data_to_send() else "NO"
                                        , "YES" if frontend_send_done else "NO"))

                    print("iccom thread exiting")

                def frontend_rx_thread():
                    global total_rx_msgs_backend
                    global total_rx_msgs_confirmed_backend
                    global total_rx_bytes_backend
                    global total_tx_bytes_backend
                    global total_tx_msgs_backend

                    global total_rx_msgs_frontend
                    global total_rx_bytes_frontend
                    global total_tx_msgs_frontend
                    global total_tx_bytes_frontend

                    while (total_rx_msgs_frontend < ITERATIONS):
                        rx_fr, addr = iccan.sock.recvfrom(iccan.can_frame_size)
                        rx_can_id, rx_data_size, rx_data = iccan.dissect_can_frame(rx_fr)

                        it = total_rx_msgs_frontend

                        exp_can_id = build_can_id(it)
                        exp_can_data = build_data(it)

                        if rx_can_id != exp_can_id:
                            raise Exception("Unexpected CAN frame ID from backend:\n"
                                        " * expected: %d\n"
                                        " * got: %d\n"
                                        " RX US FRAME: %s" % (exp_can_id, rx_can_id, str(msg)))

                        if rx_data_size != len(exp_can_data):
                            raise Exception("Unexpected CAN frame data length from backend:\n"
                                        " * expected: %d\n"
                                        " * got: %d\n"
                                        " RX US FRAME: %s" % (len(exp_can_data), rx_data_size, str(msg)))
                        
                        if rx_data != exp_can_data:
                            raise Exception("Unexpected CAN frame data from backend:\n"
                                        " * expected: %s\n"
                                        " * got: %s\n"
                                        " RX US FRAME: %s" % (str(exp_can_data), str(rx_data), str(msg)))

                        total_rx_msgs_frontend += 1
                        total_rx_bytes_frontend += rx_data_size

                        if (total_rx_msgs_frontend % REPORT_INTERVAL == 0):
                            print("fr_rx: rcv: %d" % (total_rx_msgs_frontend,))

                    print("frontend rx thread exiting")

                # communication itself
                iccom_th = threading.Thread(target=iccom_thread, args=())
                frontend_rx_th = threading.Thread(target=frontend_rx_thread, args=())
                backend_tx_th = threading.Thread(target=backend_tx_thread, args=())

                print("Starting comm threads")
                backend_tx_th.start()
                iccom_th.start()
                frontend_rx_th.start()
                print("Comm threads started")

                no_bufs_count = 0
                iters_done = 0
                try:
                    for it in range(ITERATIONS):
                        can_id = build_can_id(it)
                        can_data = build_data(it)
                        fr = iccan.build_can_frame(can_id, can_data)

                        while True:
                            try:
                                res = iccan.sock.send(fr)
                            except OSError as e:
                                # The internal list of buffers-to send was filled to the brim
                                # currently it is 64 buffers (configured by ICCOM_CAN_FIFO_DEPTH
                                # macro in iccom_socketcan.c) the send will return ENOBUFS.
                                #
                                # This is fine, we'll just wait for the FIFO TX queue to
                                # get smaller, before we continue
                                if (e.errno == errno.ENOBUFS):
                                    sleep(0.1)
                                    no_bufs_count += 1
                                    continue
                                else:
                                    raise
                            break

                        total_tx_bytes_frontend += len(can_data)
                        total_tx_msgs_frontend += 1
                        iters_done += 1
                        if (it % REPORT_INTERVAL == 0):
                            print("fr_tx: %d pkts" % (it,))
                except:
                    raise
                finally:
                    frontend_send_done = True
                    print(">>> Waiting for comm threads to join.................")
                    print("   * No transmission buffers situation occured: %d" % (no_bufs_count))
                    if (iters_done > 0):
                        print("   * No transmission buffers per package: %.03f" % (float(no_bufs_count) / float(iters_done)))
                    iccom_th.join()
                    frontend_rx_th.join()
                    backend_tx_th.join()
                    print(">>> Comm threads joined")

                # general statistics check

                stat = iccan.get_statistics()
                if (EXPECTED_NO_TX_ERRORS):
                    if stat["tx_errors"] != 0:
                        raise Exception("Got TX errors (expected none): %d\n" % (stat["tx_errors"],))
                    if stat["tx_packets"] != orig_stat["tx_packets"] + ITERATIONS:
                        raise Exception("Unexpected count of TX packages:\n"
                                        " * got: %d\n"
                                        " * expected: %d"
                                        % (stat["tx_packets"]
                                           , orig_stat["tx_packets"] + ITERATIONS))
                    if stat["tx_bytes"] != orig_stat["tx_bytes"] + total_tx_bytes_frontend:
                        raise Exception("Unexpected count of TX bytes:\n"
                                        " * got: %d\n"
                                        " * expected: %d"
                                        % (stat["tx_bytes"]
                                           , orig_stat["tx_bytes"] + total_tx_bytes_frontend))
                if stat["rx_packets"] != orig_stat["rx_packets"] + ITERATIONS:
                    raise Exception("Unexpected count of RX packages:\n"
                                    " * got: %d\n"
                                    " * expected: %d"
                                    % (stat["rx_packets"], orig_stat["rx_packets"] + ITERATIONS))
                if stat["rx_bytes"] != orig_stat["rx_bytes"] + total_rx_bytes_frontend:
                    raise Exception("Unexpected count of RX bytes:\n"
                                    " * got: %d\n"
                                    " * expected: %d"
                                    % (stat["rx_bytes"]
                                       , orig_stat["rx_bytes"] + total_rx_bytes_frontend))

##################################################################################### END

# Configuration for backend TX confirmation timeout.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_config__drop_echo_tx_frame_after_msec(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom CAN dev and change the drop_echo_tx_frame_after_msec"
                                "value, check that it appled"
                     , "test_id":  (params["test_id"] if "test_id" in params
                                   else "socketcan_config__drop_echo_tx_frame_after_msec")
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                # NOTE: setting the value checks for success internally
                iccan.set_drop_echo_tx_frame_after_msec(5000)
                iccan.set_drop_echo_tx_frame_after_msec(1000)
                iccan.set_drop_echo_tx_frame_after_msec(100)
                iccan.set_drop_echo_tx_frame_after_msec(0)

 # Configuration for backend command response timeout.
#
# @params Test parameters
# @get_test_info Test information request
#
# NOTE: only requirement: iccom, iccom_can and fd_test_transport
#       modules are inserted
def test_socketcan_config__cmd_timeout_msec(params, get_test_info=False):
        if (get_test_info):
            return { "test_description": "create iccom CAN dev and change the cmd_timeout_msec"
                                "value, check that it appled"
                     , "test_id":  (params["test_id"] if "test_id" in params
                                   else "socketcan_config__cmd_timeout_msec")
                     , "applicable": KernelUtils.dynamic_dt_supported() }

        KernelUtils.ensure_dynamic_dt()

        with IccomTestEnv() as te:
            with IccomSocketCan(te.get_one_iccom_name()
                        , params["iccom_ctl_ch"]
                        , params["iccom_data_ch"], te) as iccan:

                # NOTE: setting the value checks for success internally
                iccan.set_cmd_timeout_msec(5000)
                iccan.set_cmd_timeout_msec(1000)
                iccan.set_cmd_timeout_msec(100)
                iccan.set_cmd_timeout_msec(0)
 
class IccomSocketCanTester(GeneralTest):

        def __init__(self, config=None, skip_list=None, run_list=None):
                super(IccomSocketCanTester, self).__init__("iccom_socketcan", skip_list, run_list, config=config)

        # Runs all the iccom socket tests
        def run_tests(self):

                self.test(test_socketcan_create
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_create_remove_cycle
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                            , "cycles": 3
                        })

                self.test(test_socketcan_basic_write
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_multiple_write
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_basic_read
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_multiple_read
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_config__drop_echo_tx_frame_after_msec
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_config__cmd_timeout_msec
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                        })

                self.test(test_socketcan_intensive_io
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                            , "tx_timeout_msec": 20000
                            , "expected_no_tx_errors": True
                            , "packets_count": 1<<11
                        })

                self.test(test_socketcan_intensive_io
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                            , "tx_timeout_msec": 500
                            , "expected_no_tx_errors": False
                            , "packets_count": 1<<8
                            , "test_id": "socketcan_intensive_io_with_expected_tx_timeouts"
                        })

                self.test(test_socketcan_intensive_io
                        , { "iccom_ctl_ch": 1624
                            , "iccom_data_ch": 2033
                            , "tx_timeout_msec": 0
                            , "expected_no_tx_errors": True
                            , "packets_count": 1<<8
                            , "test_id": "socketcan_intensive_with_disabled_tx_timeout"
                        })


def run_tests(test_config):

        tester = IccomSocketCanTester(skip_list=[
            #"socketcan_create"
            #, "socketcan_create_remove_cycle"
            #, "iccom_can_basic_write"
            #, "iccom_can_multiple_write"
            #, "socketcan_basic_read"
            #, "socketcan_multiple_read"
            #, "iccom_can_intensive_io"
        ], config=test_config)

        tester.run_tests()

        tester.print()

        return tester