
iccom_test_config = {}

iccom_test_config["description"] = "This config defines the test configuration to run in QEMU"

iccom="iccom"
iccom_skif="iccom_skif"
iccom_tty="iccom_tty"
iccom_socketcan="iccom_socketcan"

# After this line Docker script will add extra arguments to tweak the
# test run inside of QEMU. This is normally achieved by something like
# following cmdline:
#   COPY test_config_base.py test_config.py
#   RUN echo 'iccom_test_config["TEST_MODULES"] = [iccom, iccom_tty]' \
#           >> test_config.py