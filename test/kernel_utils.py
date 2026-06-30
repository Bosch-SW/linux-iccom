import re
import subprocess

# General Kernel utils used in tests
class KernelUtils:

    def get_kernel_version():

        proc = subprocess.Popen(['uname', '-r'], stdin = subprocess.PIPE
                                , stdout = subprocess.PIPE)
        stdout, stderr = proc.communicate()
        kernel_str =  stdout.decode("unicode_escape")

        m = re.match(r"(?P<major>\d+)\.(?P<minor>\d+)\..*", kernel_str)

        kernel_major_ver = int(m.group('major'))
        kernel_minor_ver = int(m.group('minor'))

        return (kernel_major_ver, kernel_minor_ver)

    def dynamic_dt_supported():
        kernel_ver = KernelUtils.get_kernel_version()
        kver = 1000 * kernel_ver[0] + kernel_ver[1]
        return False if kver < 6 * 1000 + 9 else True

    def ensure_dynamic_dt():
        if not KernelUtils.dynamic_dt_supported():
             raise Exception("NOTE: dynamic DT table required, it comes with"
                   " kernels >= v6.9, while current kernel is older.")

