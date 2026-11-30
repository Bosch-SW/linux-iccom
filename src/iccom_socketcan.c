/*
 * This file defines the ICCom bus based CAN driver to enable the
 * SocketCAN interface on top of the ICCom stack.
 *
 * Copyright (c) 2026 Robert Bosch GmbH
 * Artem Gulyaev <Artem.Gulyaev@de.bosch.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along * with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

// SPDX-License-Identifier: GPL-2.0


#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/can/dev.h>
#include <linux/platform_device.h>
#include <linux/netdevice.h>
#include <linux/ethtool.h>
#include <linux/types.h>
#include <linux/iccom.h>


#define ICCOM_CAN_DRV_NAME	"iccom_can"

// The max allowed ICCom device name to use for creation of a new
// ICCom SocketCAN instance
#define ICCOM_DEV_NAME_LEN 63

// Max lenght of the DT node name of iccom can device.
#define ICCOM_CAN_NODE_NAME_LEN 63

// In average current setting the single unit of exchange at ICCom level will be
// about 256 Bytes which contains approx 12 can frames. 64 frames is 5 packages
// to be processed. And we need to get a confirmation from the other side at least
// once within 5 packages sent - reasonable.
//
// NOTE: confirmation is related to number of CAN messages, not to specific CAN message.
#define ICCOM_CAN_FIFO_DEPTH	64

// The default time to wait for the command to be executed by backend.
#define ICCOM_CAN_DEFAULT_CMD_TIMEOUT_MSEC 300

/* ---------------------- LOGGING  SECTION ----------------------------- */

#define ICCOM_CAN_BUG(error_condition, error_action)   \
	if (unlikely(error_condition)) {                             \
		netdev_err(ndev, "bug! "#error_condition"; %s:%d/%s\n"   \
				, __FILE__, __LINE__, __func__);        		 \
		error_action;                                            \
	}

#define ICCOM_CAN_BUG_RAW(error_condition, error_action)   \
	if (unlikely(error_condition)) {                             \
		pr_err("iccom_can: bug! "#error_condition"; %s:%d/%s\n"  \
				, __FILE__, __LINE__, __func__);        		 \
		error_action;                                            \
	}

/* --------------------- UTILITIES SECTION ----------------------------- */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6,4,0)
	#define ICCOM_CAN_CLASS_MODIFIER const
	#define ICCOM_CAN_CLASS_ATTR_MODIFIER const
#else
	#define ICCOM_CAN_CLASS_MODIFIER
	#define ICCOM_CAN_CLASS_ATTR_MODIFIER
#endif

/* ------------------------ STRUCTS SECTION ---------------------------- */

// The formal definition of bittiming table, but effectively, due
// to the proxy-nature of the driver it is not really of use,
// just to satisfy the formal parameters.
static struct can_bittiming iccom_can_bittiming = {
	.bitrate = 125000
	, .sample_point = 870
	, .tq = 1000
	, .prop_seg = 0
	, .phase_seg1 = 0
	, .phase_seg2 = 2
	, .sjw = 0
	, .brp = 1
};

// The main layout is the following for now.
//
// We have a driver which uses simple ICCom communication layout:
//
//							Main CAN channel (iccom_can_priv->data_ch).
//										here the main
//									data flows in a form of
//									   CAN data frames:
//								NOTE: the CAN Backend errors
//									are usually reported as
//									CAN error frames on this
//									channel as well.
//           CAN Backend        <------------------------->   ICCom SocketCAN driver
//		(actually runs the CAN
//		   communication)     <----------------------------->
//							the ctl channel (@iccom_can_priv->ctl_ch)
//									for "private" communication
//								between CAN Backend and SocketCAN
//									driver.
//								* turn OFF / ON commands
//								* CAN frames TX confirmation
//								* HW configuration commands and responses
//								NOTE: errors are mostly (whenever possible)
//									are reported via CAN error frames using
//									the @data_ch
//

// Technical interaction between CAN frontend and CAN backend message.
// @type bitfield, with values defined by @iccom_can_ctl_msg_type.
// @p1, @p2, @p3 the parameters of the message, which interpretation depends
//		on the @type value, see @iccom_can_ctl_msg_type
//
// On control channel we always get the iccom_can_ctl_msg, errors
// are delivered via data channel and error CAN frames.
struct iccom_can_ctl_msg {
	uint8_t type;
	uint8_t p1;
	uint8_t p2;
	uint8_t p3;
}  __attribute__((packed));

// @ICCOM_CAN_CTL_UNDEF not to be used.
// @ICCOM_CAN_CTL_EV (event sent from backend to frontend)
//		@p1 event type, see the @iccom_can_ctl_ev_type for details.
// @ICCOM_CAN_CTL_CMD the command from (for now from frontend to backend) to set
//		some parameters and options, turn our virtual CAN controller on and off
// 		(asking backend to stop IO operations on our behalf), etc..
//		@p1 request seq. ID, for general tracking and ordering of requests.
//		@p2 cmd type (ID)
//		@p3 parameter (cmd-dependent)
// @ICCOM_CAN_CTL_CMD_RES the response to the command.
//		@p1 request (original cmd) seq. ID, for general tracking and ordering of responses.
//		@p2 cmd type (ID)
//		@p3 response (cmd-dependent)
enum iccom_can_ctl_msg_type {
	ICCOM_CAN_CTL_UNDEF = 0,
	ICCOM_CAN_CTL_EV = 1,
	ICCOM_CAN_CTL_CMD = 2,
	ICCOM_CAN_CTL_CMD_RES = 3,
};

// @ICCOM_CAN_CTL_EV_UNDEF not to be used.
// @ICCOM_CAN_CTL_EV_TX_CONFIRM
// 		confirm number of frames as "sent",
//		@p2 contains the number of confirmed-to-be-TX frames
// 			(confirmation in FIFO order)
//		@p3 reserved.
//
//      NOTE: this message shall come occasionally, not on every our CAN message
//		  sent to the bus - the aim is that backend will aggregate the message
//		  confirmations in groups of approximately half of ICCOM_CAN_FIFO_DEPTH
//        when message queue is not empty. If it is empty, then yes, confirmation
//        comes per single CAN message.
// @ICCOM_CAN_CTL_EV_ERR the error event which is not deliverable via CAN frame
//		error reporting.
//		@p2 is the error ID
// 		@p3 error-dependent info
enum iccom_can_ctl_ev_type {
	ICCOM_CAN_CTL_EV_UNDEF = 0,
	ICCOM_CAN_CTL_EV_TX_CONFIRM = 1,
	ICCOM_CAN_CTL_EV_ERR = 2,
};

// See the @ICCOM_CAN_CTL_CMD.
// 
// NOTE: note, that for safety reasons no backend-hw configurations
//	are allowed to Linux side toward backend, backend configures the
//  CAN HW independently and the only configuration changeable to frontend
//  are the things related to the backend-frontend interactions.
//
// @ICCOM_CAN_CTL_CMD_TURN_ON turn on the CAN backend device
//		response: 0 on success, else the error code
// @ICCOM_CAN_CTL_CMD_TURN_OFF turn off the CAN backend device
//		response: 0 on success, else the error code
enum iccom_can_ctl_cmd_type {
	ICCOM_CAN_CTL_CMD_UNDEF = 0,
	ICCOM_CAN_CTL_CMD_TURN_ON = 1,
	ICCOM_CAN_CTL_CMD_TURN_OFF = 2,
};

// Command structure. Tracks the remote command execution flow.
//
// @lock structure protection lock.
// @done completion, triggered upon current command gets answered.
// @seq_id global sequence ID for the currently executed command.
// @type the cmd type (ID) of the current cmd,
//		NOTE: if == ICCOM_CAN_CTL_CMD_UNDEF, then no current command.
// @param the command parameter passed to the backend.
// @result latest completed cmd result if in range of uint8_t,
//  	if negative then contains local error, normally a case when cmd
// 		is not responded by backend.
// @timeout_msec the number of milliseconds needed to declare the cmd as timed out.
struct iccom_can_cmd_struct {
	struct mutex lock;
	struct completion done;
	uint8_t seq_id;
	volatile uint8_t type;
	uint8_t param;
	int result;
	unsigned int timeout_msec;
};

// @can CAN framework data
// @iccom the bound iccom device we work with.
// @iccom_pdev platform device of iccom to track the references.
// @data_ch the ICCom channel number used for CAN data IO (can_frame structs IO).
// @ctl_ch the ICCom channel used to control the CAN device (say, turn it on/off)
//		and report the number or TX frames.
// @tx_head the head of the TX queue (frames waiting to be confirmed), next write pos.
// @tx_tail the tail of the TX queue, next read pos.
//		tx_head == tx_tail  =>   tx queue is empty.
// @max_tx_pending_time_msec the maximal pending time, before we consider the
//		requested TX frames as failed. If a TX queue is not getting new packages
//		to send, but remains non-empty longer than @max_tx_pending_time_msec, then
//		the echo skbs will be dropped. The threshold is expected to be large enough
//		to avoid any false-positive triggering.
//		NOTE: setting it to 0 will disable the timeout
// @tx_echo_mutex protects the pending-tx-confirmation queue of TXed packets.
// @tx_confirmation_timer launches the TX queue cleanup on timeout. Timer starts
//		when TX queue gets full.
// @tx_cleanup_work the timeout for TX-confirmation work (scheduled by timer).
// @cmd the currently executing remote cmd.
// @default_cmd_timeout the default cmd timeout value
// @ndev the network device wrapping us.
struct iccom_can_priv {
	struct can_priv can;	/* Must be the first member! */
	struct iccom_dev *iccom;
	struct platform_device *iccom_pdev;

	uint16_t data_ch;
	uint16_t ctl_ch;

	uint32_t tx_head;
	uint32_t tx_tail;

	uint32_t max_tx_pending_time_msec;
	struct mutex tx_echo_mutex;
	struct timer_list tx_confirmation_timer;
	struct work_struct tx_cleanup_work;

	struct iccom_can_cmd_struct cmd;
	unsigned int default_cmd_timeout;

	struct net_device *ndev;
};


/* ------------------- DECLARATIONS SECTION ---------------------------- */

static int iccom_can_expect_cmd_res(struct net_device *ndev);


/* ----------------------- MAIN CODE SECTION --------------------------- */

// Removes pending-tx-confirmation echo skb from the line.
// * confirms @confirmed count of the packets
// * then drops expired packets (if such exist in the line)
//   NOTE: if @drop_all is set, then drops everything from the line.
//
// @confirmed  number of packages to declare as confirmed by backend.
// @drop_all if set: force dropping all pending-tx-confirmation skbs, 
//		else: drop only expired pending-tx-confirmation skbs.
//
// THREADING: can be called from any thread
//
// RETURNS: number of dropped packages
static uint32_t iccom_can_tx_confirm(struct net_device *ndev, uint32_t confirmed, bool drop_all)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);
	struct net_device_stats *stats = &ndev->stats;

	bool wake_it = false;

	mutex_lock(&priv->tx_echo_mutex);

	while (confirmed && (priv->tx_head - priv->tx_tail)) {
		stats->tx_packets++;
		stats->tx_bytes += can_get_echo_skb(ndev, priv->tx_tail % ICCOM_CAN_FIFO_DEPTH, NULL);

		priv->tx_tail++;
		confirmed--;
		wake_it = true;
	}

	// A word of caution here: all to-be-confirmed packages might at the moment not
	// be known to backend (cause they are in transport between us and backend) so
	// the counter of the pending-to-be-sent packages on the backend is the min
	// estimation. Issues might arise if for any reason transport decides to
	// drop the frame before it reaches backend - then we would enter a sync-loss
	// state, and need to restore the sync.
	if (confirmed) {
		netdev_err_once(ndev, "sync loss on tx confirmation, backend reported"
			                  " more than we have\n");
	}

	// dropping outdated packets

	uint32_t dropped = 0;
	if (priv->max_tx_pending_time_msec) {
		const ktime_t now = ktime_get_real();
		const ktime_t threshold = now - ((ktime_t)priv->max_tx_pending_time_msec) * NSEC_PER_MSEC;
		while (priv->tx_head > priv->tx_tail) {
			struct sk_buff *oldest_skb = priv->can.echo_skb[priv->tx_tail % ICCOM_CAN_FIFO_DEPTH];
			ICCOM_CAN_BUG(IS_ERR_OR_NULL(oldest_skb), break);
			if (drop_all || (skb_tstamp(oldest_skb) < threshold)) {
				can_free_echo_skb(ndev, priv->tx_tail % ICCOM_CAN_FIFO_DEPTH, NULL);
				priv->tx_tail++;
				stats->tx_errors++;
				dropped++;
				wake_it = true;
			} else {
				break;
			}
		}
	}

	mutex_unlock(&priv->tx_echo_mutex);

	if (wake_it) {
		netif_wake_queue(ndev);
	}

	if (dropped) {
		netdev_err_once(ndev, "dropping the packets from the TX echo queue"
						" due to expired TX confirmation timeout (%u). Check tx_errors"
						" field in device statistics."
					, priv->max_tx_pending_time_msec);
	}

	return dropped;
}

inline void iccom_can_restart_tx_cleanup_timer(struct iccom_can_priv *priv)
{
	if (priv->max_tx_pending_time_msec) {
		mod_timer(&priv->tx_confirmation_timer
					, msecs_to_jiffies(priv->max_tx_pending_time_msec));
	}
}

// Cleans up the TX queue from the pending-tx-confirmation packets.
// Then unblocks the network queue.
static void iccom_can_tx_cleanup_timeout_action(struct timer_list *t)
{
	struct iccom_can_priv *priv = from_timer(priv, t, tx_confirmation_timer);
	if (priv->max_tx_pending_time_msec) {
		schedule_work(&priv->tx_cleanup_work);
	}
}

static void iccom_can_tx_cleanup_timeout_work(struct work_struct *work)
{
	struct iccom_can_priv *priv
			= container_of(work, struct iccom_can_priv, tx_cleanup_work);
		
	const uint32_t used = priv->tx_head - priv->tx_tail;

	// restart timer if nothing was dropped AND queue is still full
	const uint32_t dropped = iccom_can_tx_confirm(priv->ndev, 0, false);
	if ((dropped == 0) && (used >= ICCOM_CAN_FIFO_DEPTH)) {
		iccom_can_restart_tx_cleanup_timer(priv);
	}
}

// Backend error handler.
// Handles errors which are non-native to CAN bus (say, related to ICCom communication
// and other things not related to the CAN bus itself, like backend state, etc.).
// Gets the data from ctl channel.
//
// @cmsg the control message from the backend.
static void iccom_can_ev_backend_error_handler(struct net_device *ndev
		, struct iccom_can_ctl_msg *cmsg)
{
	// Some handlers might be here.
	(void)cmsg;
	(void)ndev;
}

// The CAN error handler (handles everything which is reported as an error CAN
// frame coming from backend). Gets data from data channel.
//
// NOTE: the issues on the backend HW are reported the same way.
//
// @cf the *sane* CAN frame to check for error reports, sanity means that
//		the data fields are cross-consistent, like data lengths are proper etc.
//		It can be discarded after this call returns.
//
// RETURNS:
//		0 if the CAN frame @cf is a normal CAN-frame,
//		!=0: if the CAN frame was handled by error handling path, so no
// 			further processing is needed.
static int iccom_can_error_handler(struct net_device *ndev
		, const struct can_frame *const cf)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);

	if (~cf->can_id & CAN_ERR_FLAG) {
		return 0;
	}
	if (cf->len < CAN_ERR_DLC) {
		netdev_dbg(ndev, "Unexpected dlc value for error frame: %d"
						", some of detailed error info will be zeroed.\n"
					, cf->len);
	}

	struct can_frame *dst_cf = NULL;
	struct sk_buff *skb = alloc_can_err_skb(ndev, &dst_cf);

	if (skb) {
		memcpy(dst_cf, cf, sizeof(struct can_frame));
	}

	int tx_errors = 0;
	int rx_errors = 0;

	netdev_dbg(ndev, "CAN error frame: "
				"0x%08x - 0x%02x 0x%02x 0x%02x 0x%02x"
				        " 0x%02x 0x%02x 0x%02x 0x%02x"
				, cf->can_id
				, cf->data[0], cf->data[1], cf->data[2], cf->data[3]
				, cf->data[4], cf->data[5], cf->data[6], cf->data[7]);

	if (cf->can_id & CAN_ERR_CNT) {
		netdev_dbg(ndev, "* txerr: %u, rxerr: %u\n", cf->data[6], cf->data[7]);
	}

	if (cf->can_id & CAN_ERR_CRTL) {
		netdev_dbg(ndev, "* class: controller error\n");
	}
	if (cf->can_id & CAN_ERR_BUSERROR) {
		netdev_dbg(priv->ndev, "* class: bus error\n");
		priv->can.can_stats.bus_error++;
	}
	if (cf->can_id & CAN_ERR_PROT) {
		netdev_dbg(priv->ndev, "*  class: protocol error\n");
	}

	// CAN protocol error info: type

	if (cf->data[2] & CAN_ERR_PROT_BIT0) {
		netdev_dbg(priv->ndev, "* * type: bit error (dominant)\n");
		tx_errors++;
	}
	if (cf->data[2] & CAN_ERR_PROT_BIT1) {
		netdev_dbg(priv->ndev, "* * type: bit error (recessive)\n");
		tx_errors++;
	}
	if (cf->data[2] & CAN_ERR_PROT_FORM) {
		netdev_dbg(priv->ndev, "* * type: form error\n");
		rx_errors++;
	}
	if (cf->data[2] & CAN_ERR_PROT_STUFF) {
		netdev_dbg(priv->ndev, "* * type: stuffing error\n");
		rx_errors++;
	}
	if (cf->data[2] & CAN_ERR_PROT_OVERLOAD) {
		netdev_dbg(priv->ndev, "* * type: overload frame transmission error\n");
		ndev->stats.rx_over_errors++;
		rx_errors++;
	};
			
	// CAN protocol error info: location

	if (cf->data[3] & CAN_ERR_PROT_LOC_CRC_SEQ) {
		netdev_dbg(priv->ndev, "* * location: crc error\n");
		rx_errors++;
	}
	if (cf->data[3] & CAN_ERR_PROT_LOC_ACK_DEL) {
		netdev_dbg(priv->ndev, "* * location: ack delimiter error\n");
		tx_errors++;
	}
	if (cf->data[3] & CAN_ERR_PROT_LOC_ACK) {
		netdev_dbg(priv->ndev, "* * location: ack error\n");
		tx_errors++;
	}


	if (cf->can_id & CAN_ERR_ACK) {
		netdev_dbg(priv->ndev, "*  class: missing-ack error\n");
	}
	if (cf->can_id & CAN_ERR_BUSOFF) {
		netdev_dbg(priv->ndev, "*  class: bus-off error\n");
	}
	if (cf->can_id & CAN_ERR_TX_TIMEOUT) {
		netdev_dbg(priv->ndev, "*  class: tx timeout by netdev drv\n");
	}
	if (cf->can_id & CAN_ERR_LOSTARB) {
		netdev_dbg(priv->ndev, "*  class: lost arbitration\n");
	}

	// controller status

	if (cf->data[1] & (CAN_ERR_CRTL_TX_WARNING | CAN_ERR_CRTL_RX_WARNING)) {
		netdev_dbg(priv->ndev, "* ctrl state: entered warning state\n");
		can_change_state(ndev, NULL, CAN_STATE_ERROR_WARNING, CAN_STATE_ERROR_WARNING);
	}
	if (cf->data[1] & (CAN_ERR_CRTL_TX_PASSIVE | CAN_ERR_CRTL_RX_PASSIVE)) {
		netdev_dbg(priv->ndev, "* ctrl state: entered passive state\n");
		can_change_state(ndev, NULL, CAN_STATE_ERROR_PASSIVE, CAN_STATE_ERROR_PASSIVE);
	}
	if (cf->can_id & CAN_ERR_BUSOFF) {
		netdev_dbg(priv->ndev, "* ctrl state: entered bus-off state\n");

		iccom_can_tx_confirm(ndev, 0, true);

		can_change_state(ndev, NULL, CAN_STATE_BUS_OFF, CAN_STATE_BUS_OFF);

		// NOTE: the iccom communication is still working, the net structure
		//	in layers above will reject to RX/TX packages.
		//
		// To get back online from OFF state the network device must be restarted
		// (in this case we send the control mesage to the backend to resume the
		//	CAN operations).
		can_bus_off(ndev);
	}
	if (cf->data[1] & CAN_ERR_CRTL_RX_OVERFLOW) {
		netdev_dbg(priv->ndev, "* ctrl state: rx overflow\n");
		ndev->stats.rx_over_errors++;
		rx_errors++;
	}

	ndev->stats.rx_errors += rx_errors;
	ndev->stats.tx_errors += tx_errors;

	if (skb) {
		netif_rx(skb);
	}

	return 1;
}

// Processes the confirmation of the 
// @cmsg valid ptr to the control message received from backend.
//
// THREADING: To be called from the ICCom delivery thread.
static void iccom_can_ev_tx_done_handler(struct net_device *ndev
		, struct iccom_can_ctl_msg *cmsg)
{
	const uint8_t tx_to_report = cmsg->p2;
	const uint8_t tx_pending_count = cmsg->p3;
	(void)tx_pending_count;

	iccom_can_tx_confirm(ndev, tx_to_report, false);
}

// Processes the command result coming from backend.
// THREADING: must be called from the ICCom delivery thread.
//		NOTE: currently relies on the fact that there is only one delivery thread.
// @cmsg valid ptr to the control message received from backend.
static void iccom_can_cmd_res_handler(struct net_device *ndev
		, struct iccom_can_ctl_msg *cmsg)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(cmsg), return);
	ICCOM_CAN_BUG(cmsg->type != ICCOM_CAN_CTL_CMD_RES, return);

	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return);
	struct iccom_can_cmd_struct *cmd = &(priv->cmd);

	const uint8_t cmd_seq_id = cmsg->p1;
	const uint8_t cmd_type = cmsg->p2;
	const uint8_t cmd_res = cmsg->p3;

	// If we have collided with the command update, this means we are already too
	// late, so we just discard without blocking iccom delivery thread, which
	// is important.
	// NOTE: this works because proper flows for now expect no nested command call
	//		attempts (while the current command is pending), else there is still a
	// 		chance (despite a tiny one) of dropping valid response.
	if (!mutex_trylock(&cmd->lock)) {
		netdev_err(ndev, "lost cmd resp: %u\n", cmd_type);
		return;
	}

	if (cmd->type == ICCOM_CAN_CTL_CMD_UNDEF) {
		mutex_unlock(&cmd->lock);
		netdev_err(ndev, "got cmd response while nothing is expected, cmd_type: %u\n"
					, cmd_type);
		return;
	}
	if (cmd_seq_id != cmd->seq_id) {
		const uint32_t diff = (uint32_t)(cmd->seq_id - cmd_seq_id);
		mutex_unlock(&cmd->lock);
		netdev_err(ndev, "got response for outdated cmd, id diff: %u\n", diff);
		return;
	}
	if (cmd_type != cmd->type) {
		const uint8_t expected_type = cmd->type;
		mutex_unlock(&cmd->lock);
		netdev_err(ndev, "got response for unexpected cmd: %u, expected %u\n"
			 		, cmd_type, expected_type);
		return;
	}
	if (cmd->result >= 0) {
		const uint8_t stored_res = cmd->result;
		mutex_unlock(&cmd->lock);
		netdev_err(ndev, "multiple cmd responses for the same cmd, cmd_type: %u,"
			            "stored result: %u, new result: %u\n"
					, cmd_type, stored_res, cmd_res);
		return;
	}
	cmd->result = cmd_res;
	mutex_unlock(&cmd->lock);

	// NOTE: if a command would be reinitialized here suddenly, the result will
	//		contain default -EFAULT value, and despite of completion the return
	//		value will indicate a fault. I don't want to hold mutex while
	//		waking up with potential schedule().

	// only one command can be executed at once, so we release only one waiting thread
	complete(&cmd->done);
}

// The CAN backend control messages handler. Handles all messages on the control
// ICCom channel.
//
static bool iccom_can_ctl_handler(unsigned int channel
		, void *msg_data, size_t msg_len
		, void *consumer_data)
{
	ICCOM_CAN_BUG_RAW((!msg_data || !msg_len || !consumer_data), return false);

	struct net_device *ndev = consumer_data;
	struct iccom_can_priv *priv = netdev_priv(ndev);

	if ((priv->can.state == CAN_STATE_STOPPED)
		 	|| (priv->can.state == CAN_STATE_SLEEPING)) {
		return false;
	}

	// NOTE: to avoid locking on average, do when queue is at least half-full
	if ((priv->max_tx_pending_time_msec)
			&& ((priv->tx_head - priv->tx_tail) >= ICCOM_CAN_FIFO_DEPTH / 2)) {
		schedule_work(&priv->tx_cleanup_work);
	}

	if (msg_len < sizeof(struct iccom_can_ctl_msg)) {
		netdev_err_once(ndev, "got too small CAN backend feedback.\n");
		return false;
	}

	struct iccom_can_ctl_msg *cmsg = (struct iccom_can_ctl_msg *)msg_data;

	if (cmsg->type == ICCOM_CAN_CTL_EV) {
		// if we're in OFF state, we drop events, we only
		// can send command message to the backend in the OFF
		// state and process result
		if (priv->can.state == CAN_STATE_BUS_OFF) {
			return false;
		}
		const uint8_t ev_type = cmsg->p1;
		if (ev_type == ICCOM_CAN_CTL_EV_ERR) {
			iccom_can_ev_backend_error_handler(ndev, cmsg);
		} else if (ev_type == ICCOM_CAN_CTL_EV_TX_CONFIRM) {
			iccom_can_ev_tx_done_handler(ndev, cmsg);
		}
	} else if (cmsg->type == ICCOM_CAN_CTL_CMD_RES) {
		iccom_can_cmd_res_handler(ndev, cmsg);
	} else {
		netdev_err_once(ndev, "got unsupported CAN backend feedback type.\n");
	}

	return false; // tell ICCom to discard the data from the storage.
}

// Minimal amount of data (in bytes) required to be sent via ICCom ch to pass
#define iccom_can_min_can_msg_size() 2

// NOTE: on-wire transmission for structured fields is big endian.
//
// Unpacks the struct can_frame received over the ICCom channel.
// The data on the ICCom "wire" can be quite truncated to
// pass only the relevant part of the can_frame structure.
//
// @msg_data original data to unpack
// @msg_len the length of @msg_data (bytes)
// @dst_cf {valid ptr to allocated struct can_frame}
//
//  Bytes and fields:
// |   |   |   |   |   |   |   |   |   |   |   |   |   |   |   |   |
// |     CAN ID    |len|pad|res|dlc|            data               |
// .    4 byte     .   4x1 byte    .         up to 8 bytes         .
//
// If all fields of the CAN frame starting from some point are 0
// or not-present - we may just avoid transmitting those values,
// and pad the missind data with zeroes upon receiving.
//
// CAN message (see @canid_t description):
//  * bit 0-28	: CAN identifier (11/29 bit)
//  * bit 29	: error message frame flag (0 = data frame, 1 = error message)
//  * bit 30	: remote transmission request flag (1 = rtr frame)
//  * bit 31	: frame format flag (0 = standard 11 bit, 1 = extended 29 bit)
//
// Allowed on-wire sizes:
//	* 2 bytes: contains single classical frame ID of 11 bits, everything else is 0.
//  * 4 bytes: contains full can_id of 4 bytes, everything else is 0.
//  * 5 bytes: contains full can_id of 4 bytes and len byte with data size,
//			data (which is not physically transmitted) is padded with 0, but
//			has given size (up to CAN_MAX_DLEN).
//  * 8 bytes: same as 5 bytes, but with non-zero dlc.
//  * [9 bytes; sizeof(struct can_frame)]: contains can_id, len, pad, res, dlc
//			and fitting amount of non-zero data (rest of the data (up to the len
//			bytes) is assumed to be 0).
//
// RETURNS:
//		0: on success
//		<0: negated error code on failure
static int iccom_can_unpack_from_wire(
		void *msg_data, size_t msg_len
		, struct can_frame *dst_cf)
{
	if (msg_len > sizeof(*dst_cf)) {
		return -EFAULT;
	}
	if (msg_len != sizeof(*dst_cf)) {
		memset(dst_cf, 0, sizeof(*dst_cf));
	}

	switch (msg_len) {
	case 2:
		dst_cf->can_id = __be16_to_cpu(*((uint16_t*)msg_data));
		return 0;
	case 4:
		dst_cf->can_id = __be32_to_cpu(*((uint32_t*)msg_data));
		return 0;
	case 5:
		dst_cf->can_id = __be32_to_cpu(*((uint32_t*)msg_data));
		dst_cf->len = *((uint8_t*)msg_data + 4);
		return 0;
	case 8:
		dst_cf->can_id = __be32_to_cpu(*((uint32_t*)msg_data));
		dst_cf->len = *((uint8_t*)msg_data + 4);
		dst_cf->len8_dlc = *((uint8_t*)msg_data + 7);
		return 0;
	}
	if (msg_len >= 9) {
		dst_cf->can_id = __be32_to_cpu(*((uint32_t*)msg_data));
		dst_cf->len = *((uint8_t*)msg_data + 4);
		dst_cf->len8_dlc = *((uint8_t*)msg_data + 7);
		memcpy(dst_cf->data, (uint8_t*)msg_data + 8, msg_len - 8);
		return 0;
	}
	return -EINVAL;
}

// Packs the data into a given allocated area.
// The resulting format shall be compatible with @iccom_can_unpack_from_wire
// input format.
// See @iccom_can_unpack_from_wire for details.
//
// @cf the valid struct can_frame pointer
// @dst_buf the valid buf pointer
// @buf_size the size of the buffer @dst_buf, best to be of sizeof(struct can_frame)
//		unless you know it is clearly packable into smaller size.
//
// RETURNS:
//		>0: the resulting data size in the @dst_buf
//		<0: on error (negated error code)
static ssize_t iccom_can_pack_to_wire(
		const struct can_frame *const cf
		, void *dst_buf, const size_t buf_size)
{
	uint8_t *b = ((uint8_t*)cf) + sizeof(*cf) - 1;
	while (!(*b) && b >= ((uint8_t*)cf) + sizeof(cf->can_id)) {
		b--;
	}

	uint8_t used = (b + 1) - ((uint8_t*)cf);

	switch (used) {
	case 6:
	case 7: used = 8; break;
	};

	if (used <= sizeof(cf->can_id)) {
		if ((cf->can_id & 0x0000FFFF) == cf->can_id) {
			if (buf_size < 2) {
				return -ENOMEM;
			}
			*((uint16_t*)dst_buf) = __cpu_to_be16((uint16_t)cf->can_id);
			return 2;
		} else {
			if (buf_size < 4) {
				return -ENOMEM;
			}
			*((uint32_t*)dst_buf) = __cpu_to_be32(cf->can_id);
			return 4;
		}
	}

	if (buf_size < used) {
		return -ENOMEM;
	}

	*((uint32_t*)dst_buf) = __cpu_to_be32(cf->can_id);
	memcpy((uint8_t*)dst_buf + sizeof(cf->can_id), &(cf->len), used - sizeof(cf->can_id));

	return used;
}

// TODO: if msg data > the CAN frame size interpret it as an
//		array of full CAN frames. This would allow to send multiple
//		CAN frames with less transport overhead using a single ICCom
// 		message.
static bool iccom_can_data_handler(unsigned int channel
		, void *msg_data, size_t msg_len
		, void *consumer_data)
{
	struct net_device *ndev = consumer_data;
	if (IS_ERR_OR_NULL(ndev)) {
		return false;
	}

	struct iccom_can_priv *priv = netdev_priv(ndev);
	struct net_device_stats *stats = &ndev->stats;

	if ((priv->can.state == CAN_STATE_STOPPED)
		 	|| (priv->can.state == CAN_STATE_SLEEPING)) {
		return false;
	}

	// NOTE: to avoid locking on average, do when queue is at least half-full
	if ((priv->max_tx_pending_time_msec)
			&& ((priv->tx_head - priv->tx_tail) >= ICCOM_CAN_FIFO_DEPTH / 2)) {
		schedule_work(&priv->tx_cleanup_work);
	}

	// we are formally OFF, so shall not get any frames, and even if we get, we drop them
	if (priv->can.state == CAN_STATE_BUS_OFF
			|| priv->can.state == CAN_STATE_STOPPED) {
		return false;
	}

	if (IS_ERR_OR_NULL(msg_data)) {
		netdev_dbg(ndev, "RX: ill-data-ptr from ICCom data channel.\n");
		stats->rx_errors++;
		return false;
	}
	if (msg_len < iccom_can_min_can_msg_size()) {
		netdev_dbg(ndev, "RX: too small data from ICCom data channel.\n");
		stats->rx_errors++;
		return false;
	}

	struct can_frame cf;
	int err = iccom_can_unpack_from_wire(msg_data, msg_len, &cf);
	if (err) {
		netdev_dbg(ndev, "RX: failed to unpack CAN frame: err: %d"
					", src data size: %zu", err, msg_len);
		stats->rx_errors++;
		stats->rx_length_errors++;
	}

	// check for sanity

	if (cf.len > CAN_MAX_DLEN) {
		netdev_dbg(ndev, "RX: ill-formed CAN frame on "
					"ICCom data channel. Data len field: %d.\n"
					, cf.len);
		stats->rx_errors++;
		stats->rx_frame_errors++;
		return false;
	}

	// check for error-path entry conditions
	if (iccom_can_error_handler(ndev, &cf)) {
		return false;
	}

	// TODO: the skb has a destructor entry which can be defined to
	//        release the data which was provided, if the full frame
	//        was sent, we technically can use destructor to release iccom storage
	//        data and avoid copying it when creating skb.

	// TODO: handle the BUS_OFF case, when we get the can frame after we got a report
	// 		about entering into a bus-off state, shall we expect backend to get resumed
	// 		automatically, or we must instruct backend to get restarted?

	// propagate it upwards

	// NOTE: ICCom allows to give off the ownership of the message data
	//		allowing no-copy propagation, but skb has own memory world
	//		which we can not simply throw our data into.

	struct can_frame *dst_cf = NULL;
	struct sk_buff *skb = alloc_can_skb(priv->ndev, &dst_cf);
	if (!skb) {
		stats->rx_dropped++;
		return false;
	}

	memcpy(dst_cf, &cf, sizeof(struct can_frame) - CAN_MAX_DLEN + cf.len);
	stats->rx_bytes += cf.len;
	stats->rx_packets++;

	netif_receive_skb(skb);
	return false;
}

// Handles entering into the command-to-backend sequence.
// @cmd_type the command type to issue
// @param optional parameter to the command, set it to 0 if not used.
// @timeout_msec timeout for the command in msec.
// @wait_completion block
// THREADING: not to be called from interrupt context (function
// 		may sleep in any scenario and will sleep if @wait_completion is set).
// RETURNS:
//		if @wait_completion is set:
//			>=0 : return code of the command from backend (in uint8_t range).
//			<0: negated error code (on failure to issue the command)
//		else:
//			== 0 : send was successful
//			<0: negated error code (on failure to issue the command)
static int iccom_can_issue_cmd(struct net_device *ndev
		, uint8_t cmd_type, uint8_t param, int timeout_msec
		, bool wait_completion)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return -EFAULT);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return -EFAULT);
	struct iccom_can_cmd_struct *cmd = &(priv->cmd);
	ICCOM_CAN_BUG(cmd_type == ICCOM_CAN_CTL_CMD_UNDEF, return -EFAULT); 

	// NOTE: exra check before locking: to avoid unnecessary lock
	//		which might drop the valid answer from the backend.
	if (cmd->type != ICCOM_CAN_CTL_CMD_UNDEF) {
		return -EBUSY;
	}

	mutex_lock(&cmd->lock);
	if (cmd->type != ICCOM_CAN_CTL_CMD_UNDEF) {
		mutex_unlock(&cmd->lock);
		return -EBUSY;
	}
	reinit_completion(&cmd->done);
	cmd->seq_id++;
	cmd->type = cmd_type;
	cmd->result = -EFAULT;
	cmd->timeout_msec = timeout_msec;
	cmd->param = param;

	struct iccom_can_ctl_msg cmsg = {ICCOM_CAN_CTL_CMD, cmd->seq_id
		                             , cmd->type, param};
	mutex_unlock(&cmd->lock);

	int res = iccom_post_message(priv->iccom, (char*)(&cmsg), sizeof(cmsg)
					, priv->ctl_ch, 0);
	if (res < 0) {
		mutex_lock(&cmd->lock);
		cmd->type = ICCOM_CAN_CTL_CMD_UNDEF;
		mutex_unlock(&cmd->lock);
		netdev_err(ndev, "failed to send %u(%u) cmd to backend, error: %d\n"
				, cmd_type, param, -res);
		return -EFAULT;
	}

	if (!wait_completion) {
		return 0;
	}

	return iccom_can_expect_cmd_res(ndev);
}

// Expects the command result.
// THREADING: almost always will sleep, don't call in non-sleepable context
// RETURNS: 
//		>=0 : return code of the command from backend (in uint8_t range).
//		<0: negated error code (on failure to issue the command)
static int iccom_can_expect_cmd_res(struct net_device *ndev)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return -EFAULT);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return -EFAULT);
	struct iccom_can_cmd_struct *cmd = &(priv->cmd);
	ICCOM_CAN_BUG(cmd->type == ICCOM_CAN_CTL_CMD_UNDEF, return -EFAULT);

	const bool expired = !wait_for_completion_timeout(&cmd->done
			, msecs_to_jiffies(cmd->timeout_msec));

	mutex_lock(&cmd->lock);
	const int res = expired ? -ENODEV : cmd->result;

	if (expired) {
		netdev_err(ndev, "timeout of the %u(%u) cmd, no backend response in %d msec\n"
					, cmd->type, cmd->param, cmd->timeout_msec);
	}

	cmd->type = ICCOM_CAN_CTL_CMD_UNDEF;
	mutex_unlock(&cmd->lock);

	return res;
}

// Starts the device which was previously properly initialized.
// In our case this shall only send the command "turn on" to the backend part
// and get the confirmation from it.
//
// THREADING:
// 		* must *not* be called from ICCom delivery thread (else it will block
//		  until timeout and then fail).
//		* under normal conditions will always sleep.
//
// RETURNS: 0 on success,
//		<0: on failure (negated error code)
static int iccom_can_start(struct net_device *ndev)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);

	// enable it beforehand to not to skip the very first
	// packages sent
	can_change_state(ndev, NULL, CAN_STATE_ERROR_ACTIVE, CAN_STATE_ERROR_ACTIVE);

	int res = iccom_can_issue_cmd(ndev
			, ICCOM_CAN_CTL_CMD_TURN_ON, 0
			, priv->default_cmd_timeout
			, true);
	if (res < 0) {
		can_change_state(ndev, NULL, CAN_STATE_STOPPED, CAN_STATE_STOPPED);
		netdev_err(ndev, "failed send start cmd to backend, err: %d\n", -res);
		return res;	
	}

	if (res != 0) {
		can_change_state(ndev, NULL, CAN_STATE_STOPPED, CAN_STATE_STOPPED);
		netdev_err(ndev, "failed to start backend, backend err: %u\n"
					, res);
		return -ENODEV;
	}

	netdev_info(ndev, "can backend online.\n");
	return 0;
}

// Asks backend to stop streaming and sets the can state to STOPPED.
//
// THREADING:
// 		* must *not* be called from ICCom delivery thread (else it will block
//		  until timeout and then fail).
//		* under normal conditions will always sleep.
//
// RETURNS: 0 on success,
//		<0: on failure (negated error code)
static void iccom_can_stop(struct net_device *ndev)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);

	int res = iccom_can_issue_cmd(ndev
			, ICCOM_CAN_CTL_CMD_TURN_OFF, 0
			, priv->default_cmd_timeout
			, true);
	if (res < 0) {
		netdev_err(ndev, "failed send stop cmd to backend, err: %d\n", -res);
		return;
	}

	if (res != 0) {
		netdev_err(ndev, "failed to stop backend, backend err: %u\n"
					, res);
		return;
	}

	can_change_state(ndev, NULL, CAN_STATE_STOPPED, CAN_STATE_STOPPED);
	iccom_can_tx_confirm(ndev, 0, true);

	netdev_info(ndev, "CAN device stopped.\n");
}

// Opens CAN device and commands backend to run.
//
// RETURNS:
//		0: on success,
//		<0: on failure (negated error code)
static int iccom_can_open(struct net_device *ndev)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return -EFAULT);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return -EFAULT);

	int res = open_candev(ndev);
	if (res < 0) {
		netdev_err(ndev, "open_candev() failed, error %d\n", -res);
		goto fail;
	}

	res = iccom_can_start(ndev);
	if (res < 0) {
		goto fail_close;
	}

	netif_start_queue(ndev);

	return 0;

fail_close:
	close_candev(ndev);
fail:
	return res;
}

// Closes CAN device and commands backend to stop.
//
// RETURNS:
//		0: on success,
//		<0: on failure (negated error code)
static int iccom_can_close(struct net_device *ndev)
{
	netif_stop_queue(ndev);
	iccom_can_stop(ndev);
	close_candev(ndev);

	return 0;
}

static ssize_t drop_echo_tx_frame_after_msec_show(
		struct device *dev, struct device_attribute *attr, char *buf)
{
	struct net_device *ndev = to_net_dev(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);
	
	return scnprintf(buf, PAGE_SIZE, "%u\n\n"
				"Defines the timeout of the packet TX confirmation [msec]"
				" (which shall come from backend upon actual CAN packet wire TX)"
				, priv->max_tx_pending_time_msec);
}
static ssize_t drop_echo_tx_frame_after_msec_store(
		struct device *dev, struct device_attribute *attr,
		const char *buf, size_t count)
{
	struct net_device *ndev = to_net_dev(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);

	if (buf[count] != 0) {
		return -EFAULT;
	}

	uint32_t val;
	const int args_count = sscanf(buf, "%u", &val);
	if (args_count != 1) {
		netdev_err(ndev, "Bad format: provide a single non-negative"
		          " integer value for drop_echo_tx_frame_after_msec."
				  " It defines the time [msec] after which unconfirmed TXed"
				  " packets will be dropped from TX echo queue.");
		return -EINVAL;
	}
	priv->max_tx_pending_time_msec = val;
	netdev_info(ndev, "new drop_echo_tx_frame_after_msec value: %u [msec]"
			, priv->max_tx_pending_time_msec);

	return count;
}
static DEVICE_ATTR_RW(drop_echo_tx_frame_after_msec);

static ssize_t cmd_timeout_msec_show(
		struct device *dev, struct device_attribute *attr, char *buf)
{
	struct net_device *ndev = to_net_dev(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);
	
	return scnprintf(buf, PAGE_SIZE, "%u\n\n"
				"Defines the default command response timeout [msec]"
				" (which shall come from backend upon command execution being done)."
				, priv->default_cmd_timeout);
}
static ssize_t cmd_timeout_msec_store(
		struct device *dev, struct device_attribute *attr,
		const char *buf, size_t count)
{
	struct net_device *ndev = to_net_dev(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);

	if (buf[count] != 0) {
		return -EFAULT;
	}

	uint32_t val;
	const int args_count = sscanf(buf, "%u", &val);
	if (args_count != 1) {
		netdev_err(ndev, "Bad format: provide a single non-negative"
		          " integer value for cmd_timeout_msec."
				  " It defines the default time [msec] which is given to backend"
				  " to respond to the frontend command.");
		return -EINVAL;
	}
	priv->default_cmd_timeout = val;
	netdev_info(ndev, "new cmd_timeout_msec value: %u [msec]"
			, priv->default_cmd_timeout);

	return count;
}
static DEVICE_ATTR_RW(cmd_timeout_msec);
	
static struct attribute *iccom_can_dev_extra_attrs[] = {
	&dev_attr_drop_echo_tx_frame_after_msec.attr,
	&dev_attr_cmd_timeout_msec.attr,
	NULL,
};

static const struct attribute_group iccom_can_dev_sysfs_extra_attr_group = {
	.attrs = iccom_can_dev_extra_attrs,
};

// TODO: PROBABLY EMPLOY COMPRESSION or DIFF MESSAGING?

//                        Data CH
//       ICCom   <-----raw-can-frames----->  CAN Drv
//
//              <--                      -->
//                |    ctl & info CH     |
//                 ----------------------
//              (turns ON/OFF the CAN "device",
//			backend provides feedback on delivery)
//
// Single can_frame struct is 16 bytes.
//
// General considerations: we aim for faster operations, so, we send
// the can_frame data directly. In case of failures, we don't care
// in general which exact frame has failed, but we care about if anything has
// failed at all, so we don't track the specific CAN frames with extra headers,
// but provide ctl channel to feed the info on failures and, for example,
// on buffer levels.
static netdev_tx_t iccom_can_start_xmit(struct sk_buff *skb,
				       struct net_device *ndev)
{
	if (!skb || !ndev || !skb->data) {
		return NETDEV_TX_OK;
	}

	struct iccom_can_priv *priv = netdev_priv(ndev);
	const struct can_frame *const cf = (const struct can_frame *)skb->data;

	if (can_dev_dropped_skb(ndev, skb) || !priv) {
		return NETDEV_TX_OK;
	}

	// Clean up stalled TX packages
	// NOTE: to avoid locking on average, do when queue is at least half-full
	if ((priv->max_tx_pending_time_msec)
			&& ((priv->tx_head - priv->tx_tail) >= ICCOM_CAN_FIFO_DEPTH / 2)) {
		schedule_work(&priv->tx_cleanup_work);
	}

	//// TODO: to consider the diff message sending (including accumulating
	// 		several messages to say something "next 20 messages are
	// 		equal to this one").

	struct can_frame buf;
	ssize_t data_size = iccom_can_pack_to_wire(cf, &buf, sizeof(buf));
	if (data_size < 0) {
		netdev_dbg(ndev, "tx: failed to pack the can frame\n");
		ndev->stats.tx_errors++;
		return NETDEV_TX_OK;
	}

	// As long as our backend-HW will not stamp the TX time, we stamp it here
	__net_timestamp(skb);

	int res = iccom_post_message(priv->iccom, (char*)(&buf), (size_t)data_size
					, priv->data_ch, 0);
	if (res < 0) {
		return NETDEV_TX_BUSY;
	}

	// usually done to simulate the data loopback like on a real CAN device
	can_put_echo_skb(skb, ndev, priv->tx_head % ICCOM_CAN_FIFO_DEPTH, 0);
	priv->tx_head++;

	// Don't push more than the queue max size. We'll wait for confirmations first.
	if (priv->tx_head - priv->tx_tail >= ICCOM_CAN_FIFO_DEPTH) {
		netif_stop_queue(ndev);
		iccom_can_restart_tx_cleanup_timer(priv);
	}

	return NETDEV_TX_OK;
}

static const struct net_device_ops iccom_can_netdev_ops = {
	.ndo_open = iccom_can_open,
	.ndo_stop = iccom_can_close,
	.ndo_start_xmit = iccom_can_start_xmit,
	.ndo_change_mtu = can_change_mtu,
};

static const struct ethtool_ops iccom_can_ethtool_ops = {
	// declared in ethtool.h
	.get_ts_info = ethtool_op_get_ts_info,
};

// Device control from user space.
//
// RETURNS: 0 on success,
//		<0: on failure (negated error code)
static int iccom_can_do_set_mode(struct net_device *ndev, enum can_mode mode)
{
	int res = 0;
	switch (mode) {
	case CAN_MODE_START:
		res = iccom_can_start(ndev);
		if (res != 0) {
			return res;
		}
		netif_wake_queue(ndev);
		return 0;
	case CAN_MODE_SLEEP:
	case CAN_MODE_STOP:
		iccom_can_stop(ndev);
		netif_stop_queue(ndev);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* ---------------------- CLASS CODE SECTION --------------------------- */

// The dynamic node handling works starting from v6.9 kernel.
//// TODO: probably earlier, but in v6.6 kernel it adds nodes,
////	   	but has no reaction on the new DT node insertion,
////		at least it works in v6.9.
#if defined(CONFIG_OF_DYNAMIC) && defined(CONFIG_OF_OVERLAY) \
		&& LINUX_VERSION_CODE >= KERNEL_VERSION(6,9,0)

// When triggered by write from user land, creates new ICCom SocketCAN
// device, bound to the given ICCom and data- and ctl- channels.
//
// Write format:
//		<ICCom device name>:<ctl channel number to bind>:<data channel number to bind>
//
// Example:  echo -n "iccom0:10470:10471" > ./create_iccom_can
//
// @count {number} the @buf string length not-including the  0-terminator
//                 which is automatically appended by sysfs subsystem
// RETURNS:
//  count: ok
//     <0: negated error code
static ssize_t create_iccom_can_store(
		ICCOM_CAN_CLASS_MODIFIER struct class *class
		, ICCOM_CAN_CLASS_ATTR_MODIFIER struct class_attribute *attr
		, const char *buf, size_t count)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(class), return -ENODEV);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(buf), return -EINVAL);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(attr), return -EINVAL);

	char iccom_dev_name[ICCOM_DEV_NAME_LEN + 1] = {};
	int iccom_ctl_ch = 0;
	int iccom_data_ch = 0;
	
	int args_count = sscanf(buf
					,"%" __stringify(ICCOM_DEV_NAME_LEN) "[^:]:%d:%d"
					, &iccom_dev_name[0], &iccom_ctl_ch, &iccom_data_ch);
	if (args_count != 3
			|| (iccom_ctl_ch < 0) || (iccom_ctl_ch > 0xffff)
			|| (iccom_data_ch < 0) || (iccom_data_ch > 0xffff) ) {
		pr_err("iccom_can: failed to parse the iccom CAN creation cmd: '%s'."
				" The creation of the new iccom CAN device requires the"
				" following format: '<iccom dev name>:<iccom ctl channel number>"
				":<iccom data channel number>'.\n"
				" NOTE: the channel numbers must be [0; 0xffff].\n"
				" NOTE: iccom name fit into "
				__stringify(ICCOM_DEV_NAME_LEN) " chars.\n"
				" NOTE: the channels must not be used already.\n"
				, buf);
		return -EINVAL;
	}

	// Now we need to ensure that the target ICCom dev is there
	struct device *iccom_dev =
			bus_find_device_by_name(&platform_bus_type, NULL, iccom_dev_name);

	if (IS_ERR_OR_NULL(iccom_dev)) {
		pr_err("iccom_can: couldn't find iccom dev with name: %s"
				, iccom_dev_name);
		return -ENODEV;
	}

	int ret = 0;
	struct iccom_dev *iccom = dev_get_drvdata(iccom_dev);
	if (IS_ERR_OR_NULL(iccom)) {
		pr_err("iccom_can: couldn't get driver data for iccom dev: %s", iccom_dev_name);
		ret = -ENOENT;
		goto put_iccom_dev;
	}

	// Not ideal check, but it will work for non-concurrent initialization
	// scenarios, and at least will report the inconsistent configuration.

	int channels[2] = {iccom_ctl_ch, iccom_data_ch};
	
	for (int i = 0; i < ARRAY_SIZE(channels); i++) {
		int ch = channels[i];
		if (iccom_get_channel_callback(iccom, ch) != NULL) {
			pr_err("iccom_can: the channel %d of iccom device %s is already occupied"
				", will not override.", ch, iccom_dev_name);
			ret = -EBUSY;
			goto put_iccom_dev;
		}
	}

	char node_name[ICCOM_CAN_NODE_NAME_LEN + 1];
	ret = snprintf(node_name, sizeof(node_name), "iccom_can.%s:%d:%d"
			, iccom_dev_name, iccom_ctl_ch, iccom_data_ch);

	if (ret < 0 || ret >= sizeof(node_name)) {
		pr_err("iccom_can: can not render the iccom_can node name");
		ret = -EINVAL;
		goto put_iccom_dev;
	}

	// CONFIG_OF_DYNAMIC is needed to be defined for this
	struct of_changeset chgset;
	of_changeset_init(&chgset);
	struct device_node *iccom_can_node = of_changeset_create_node(
				&chgset, of_find_node_by_path("/"), node_name);

	if (IS_ERR_OR_NULL(iccom_can_node)) {
		pr_err("iccom_can: couldn't create iccom_can DT node");
		ret = -EFAULT;
		goto destroy_changeset;
	}

	if (IS_ERR_OR_NULL(iccom_can_node->parent)) {
		pr_err("iccom_can: couldn't attach iccom_can node to root node.");
		ret = -EFAULT;
		goto cleanup_dt_node;
	}

	u32 channel = iccom_ctl_ch;
	ret = of_changeset_add_prop_u32_array(&chgset
				    , iccom_can_node, "ctl_channel", &channel, 1);
	if (ret != 0) {
		pr_err("iccom_can: couldn't append `ctl_channel` property to the node");
		goto cleanup_dt_node;
	};
	channel = iccom_data_ch;
	ret = of_changeset_add_prop_u32_array(&chgset
				    , iccom_can_node, "data_channel", &channel, 1);
	if (ret != 0) {
		pr_err("iccom_can: couldn't append `data_channel` property to the node");
		goto cleanup_dt_node;
	};

	if (IS_ERR_OR_NULL(iccom_dev->of_node)) {
		ret = of_changeset_add_prop_string(&chgset
				 , iccom_can_node, "iccom_dev_name", iccom_dev_name);
		if (ret != 0) {
			pr_err("iccom_can: couldn't append `iccom_dev_name` property to the node");
			goto cleanup_dt_node;
		};
	} else {
		const phandle iccom_phandle = iccom_dev->of_node->phandle;
		ret = of_changeset_add_prop_u32_array(&chgset
						, iccom_can_node, "iccom_dev", &iccom_phandle, 1);
		if (ret != 0) {
			pr_err("iccom_can: couldn't append `iccom_dev` property to the node");
			goto cleanup_dt_node;
		};
	}

	// NOTE: It can be configured via sysfs later
	u32 cmd_timeout_msec = 1000;
	ret = of_changeset_add_prop_u32_array(&chgset
				    , iccom_can_node, "cmd_timeout_msec", &cmd_timeout_msec, 1);
	if (ret != 0) {
		pr_err("iccom_can: couldn't append `cmd_timeout_msec` property to the node");
		goto cleanup_dt_node;
	};

	// NOTE: It can be configured via sysfs later
	u32 drop_echo_tx_frame_after_msec = 1000;
	ret = of_changeset_add_prop_u32_array(&chgset
				    , iccom_can_node, "drop_echo_tx_frame_after_msec"
					, &drop_echo_tx_frame_after_msec, 1);

	ret = of_changeset_add_prop_string(&chgset
				, iccom_can_node, "compatible", "iccom_can");
	if (ret != 0) {
		pr_err("iccom_can: couldn't append `compatible` property to the node");
		goto cleanup_dt_node;
	}

	ret = of_changeset_add_prop_string(&chgset
				, iccom_can_node, "status", "okay");
	if (ret != 0) {
		pr_err("iccom_can: couldn't append `satus` property to the node");
		goto cleanup_dt_node;
	}

	pr_info("iccom_can: instantiating iccom_can.%s:%d:%d on iccom \"%s\","
		    " ctl channel %d, data channel %d"
			, iccom_dev_name, iccom_ctl_ch, iccom_data_ch
			, iccom_dev_name, iccom_ctl_ch, iccom_data_ch);

	ret = of_changeset_apply(&chgset);
	if (ret != 0) {
		pr_err("iccom_can: couldn't roll out new iccom can device node.");
		goto cleanup_dt_node;
	}

	put_device(iccom_dev);

	return count;

cleanup_dt_node:
	of_node_put(iccom_can_node);
destroy_changeset:
	of_changeset_destroy(&chgset);
put_iccom_dev:
	put_device(iccom_dev);
	iccom_dev = NULL;
	return ret;
}
#else
static ssize_t create_iccom_can_store(
		ICCOM_CAN_CLASS_MODIFIER struct class *class
		, ICCOM_CAN_CLASS_ATTR_MODIFIER struct class_attribute *attr
		, const char *buf, size_t count)
{
	pr_err("iccom_can: sorry, kernel compiled without dynamic DT support"
			" (v6.9 kernel minimum needed and CONFIG_OF_DYNAMIC and "
			"CONFIG_OF_OVERLAY are to be set):"
			" can not create new iccom_can node.");
	return -ENOTSUPP;
}
#endif //CONFIG_OF_DYNAMIC
static CLASS_ATTR_WO(create_iccom_can);

// The dynamic node handling works starting from v6.9 kernel.
//// TODO: probably earlier, but in v6.6 kernel it adds nodes,
////	   	but has no reaction on the new DT node insertion,
////		at least it works in v6.9.
#if defined(CONFIG_OF_DYNAMIC) && defined(CONFIG_OF_OVERLAY) \
		&& LINUX_VERSION_CODE >= KERNEL_VERSION(6,9,0)
//
static ssize_t remove_iccom_can_store(
		ICCOM_CAN_CLASS_MODIFIER struct class *class
		, ICCOM_CAN_CLASS_ATTR_MODIFIER struct class_attribute *attr
		, const char *buf, size_t count)
{
	char iccom_dev_name[ICCOM_DEV_NAME_LEN + 1] = {};
	int iccom_ctl_ch = 0;
	int iccom_data_ch = 0;
	
	int args_count = sscanf(buf
					,"%" __stringify(ICCOM_DEV_NAME_LEN) "[^:]:%d:%d"
					, &iccom_dev_name[0], &iccom_ctl_ch, &iccom_data_ch);
	if (args_count != 3
			|| (iccom_ctl_ch < 0) || (iccom_ctl_ch > 0xffff)
			|| (iccom_data_ch < 0) || (iccom_data_ch > 0xffff) ) {
		pr_err("iccom_can: failed to parse the iccom CAN removal cmd: '%s'."
				" The removal of the iccom CAN device requires"
				" exactly the same format as for creation of iccom CAN device"
				" (see create_iccom_can file)."
				, buf);
		return -EINVAL;
	}

	char node_name[ICCOM_CAN_NODE_NAME_LEN + 1];
	int ret = snprintf(node_name, sizeof(node_name), "iccom_can.%s:%d:%d"
			, iccom_dev_name, iccom_ctl_ch, iccom_data_ch);
	if (ret < 0 || ret >= sizeof(node_name)) {
		pr_err("iccom_can: can not render the iccom_can node name");
		return -EINVAL;
	}

	struct device_node *can_node = of_find_node_by_name(NULL, node_name);
	if (IS_ERR_OR_NULL(can_node)) {
		pr_err("iccom_can: could not find a iccom_can node with name: %s"
				, node_name);
		return -ENODEV;
	}

	ret = of_detach_node(can_node);
	if (ret != 0) {
		pr_err("iccom_can: failed to remove iccom_can node with name: %s"
				, node_name);
		of_node_put(can_node);
		can_node = NULL;
		return -EFAULT;
	}

	of_node_put(can_node);
	can_node = NULL;

	pr_info("iccom_can: removed iccom_can node with name: %s", node_name);

	return count;
}
#else
static ssize_t remove_iccom_can_store(
		ICCOM_CAN_CLASS_MODIFIER struct class *class
		, ICCOM_CAN_CLASS_ATTR_MODIFIER struct class_attribute *attr
		, const char *buf, size_t count)
{
	pr_err("iccom_can: sorry, kernel compiled without dynamic DT support"
			" (v6.9 kernel minimum needed and CONFIG_OF_DYNAMIC and"
			" CONFIG_OF_OVERLAY are to be set):"
			" can not remove iccom_can node.");
	return -ENOTSUPP;
}
#endif //CONFIG_OF_DYNAMIC
static CLASS_ATTR_WO(remove_iccom_can);

static struct attribute *iccom_can_class_attrs[] = {
	&class_attr_create_iccom_can.attr,
	&class_attr_remove_iccom_can.attr,
	NULL
};

ATTRIBUTE_GROUPS(iccom_can_class);

// The ICCom CAN class definition
//
// @name class name
// @owner the module owner
// @class_groups group holding all the attributes
static struct class iccom_can_class = {
	.name = "iccom_can",
#if LINUX_VERSION_CODE < KERNEL_VERSION(6,4,0)
	.owner = THIS_MODULE,
#endif
	.class_groups = iccom_can_class_groups
};

/* ---------------------- CLASS CODE SECTION END ----------------------- */

// Retrieves the ICCom device instance given the identification info
// from the DT node (@iccan_node).
//
// @pdev the iccan platform device
// @iccan_node the iccan DT node
//
// RETURNS: pointer to the ICCom platform device which we need to get bound to
// 		(NOTE: with the refcounter ++ already).
//      NULL on failure
static struct platform_device *iccan_iccom_pdev_from_dt(
        struct platform_device *pdev
        , struct device_node *iccan_node)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(pdev), return NULL);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(iccan_node), return NULL);

	struct platform_device *iccom_pdev = NULL;

    struct device_node *iccom_node
            = of_parse_phandle(iccan_node, "iccom_dev", 0);
    if (!IS_ERR_OR_NULL(iccom_node)) {
        iccom_pdev = of_find_device_by_node(iccom_node);
        of_node_put(iccom_node);
        iccom_node = NULL;
        if (IS_ERR_OR_NULL(iccom_pdev)) {
            dev_err(&pdev->dev, "unable to find iccom device given by"
                    " 'iccom_dev' property\n");
            return NULL;
        }
        return iccom_pdev;
    }

    // if no iccom_dev prop, we try to work with iccom_dev_name

    const char *iccom_name = NULL;
    if (of_property_read_string(iccan_node, "iccom_dev_name", &iccom_name) == 0) {
        struct device *dev
                = bus_find_device_by_name(&platform_bus_type, NULL, iccom_name);
        if (IS_ERR_OR_NULL(dev)) {
            dev_err(&pdev->dev, "unable to find iccom device given by"
                    " 'iccom_dev_name' property: %s\n", iccom_name);
            iccom_name = NULL;
            return NULL;
        }
        iccom_name = NULL;

        iccom_pdev = to_platform_device(dev);
        return iccom_pdev;
    }

    dev_err(&pdev->dev, "EITHER 'iccom_dev' property must be set for iccom CAN node"
            " and point to valid iccom device, like: 'iccom_dev = <&iccom0>;'"
            " OR 'iccom_dev_name' property must be set and have value of the"
            " target iccom device name, like: 'iccom_dev_name = \"iccom.0\";'.");
    return NULL;
}

// Initializes the remote command structure to defaults.
static void iccom_can_cmd_struct_init(
		struct net_device *ndev)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);

	mutex_init(&priv->cmd.lock);
	init_completion(&priv->cmd.done);
	priv->cmd.seq_id = 0;
	priv->cmd.type = ICCOM_CAN_CTL_CMD_UNDEF;
	priv->cmd.param = 0;
	priv->cmd.result = 0;
	priv->cmd.timeout_msec = ICCOM_CAN_DEFAULT_CMD_TIMEOUT_MSEC; 
}

// Deinitializes the remote cmd struct, shuts the 
// NOTE: can be called only when all external interfaces are cut off
//      and timeout timers are cleared in sync
static void iccom_can_cmd_struct_cleanup(
		struct net_device *ndev)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);
	priv->cmd.type = ICCOM_CAN_CTL_CMD_UNDEF;
	mutex_destroy(&priv->cmd.lock);
}

// RETURNS:
//		>0: the iccom channel number value on success
//		<0: on failure, negated error code
static int iccom_can_get_dt_iccom_ch(
		struct net_device *ndev
		, struct device_node *iccan_node
		, const char *dt_ch_field_name
		, uint16_t *iccom_ch_ptr)
{
	uint32_t ch = 0;
	int res = of_property_read_u32_index(iccan_node, dt_ch_field_name, 0, &ch);
	if (res < 0) {
		netdev_err(ndev, "failed to parse '%s' of the dt node, error: %d"
				", %s property example: '%s = <1234>;'\n"
				, dt_ch_field_name, -res, dt_ch_field_name, dt_ch_field_name);
		return res;
	}
	if ((ch & 0xFFFF0000) || !ch) {
		netdev_err(ndev, "'%s' value %u is out of valid range: [1; 0xffff]"
					, dt_ch_field_name, ch);
		return -EINVAL;
	}
	if (iccom_ch_ptr) {
		*iccom_ch_ptr = (uint16_t)ch;
	}
	return 0;
}

// Gets the properties from DT and applies them to the ICCom SocketCAN device.
// @iccan_node the DT node of the ICCom CAN device.
// RETURNS:
//		>=0: success
//		<0: failure (when mandatory field is missing, failed to be parsed)
static int iccom_can_apply_dt_config(
		struct net_device *ndev
		, struct device_node *iccan_node)
{
	struct iccom_can_priv *priv = netdev_priv(ndev);

	// those two props are mandatory
	int res = iccom_can_get_dt_iccom_ch(ndev, iccan_node, "data_channel", &priv->data_ch);
	if (res < 0) {
		return res;
	}
	res = iccom_can_get_dt_iccom_ch(ndev, iccan_node, "ctl_channel", &priv->ctl_ch);
	if (res < 0) {
		return res;
	}

	// the rest is optional, so if failed we will issue a warning but continue

	uint32_t val = 0;
	res = of_property_read_u32_index(iccan_node, "drop_echo_tx_frame_after_msec"
					, 0, &val);
	if (res < 0) {
		netdev_warn(ndev, "failed to parse"
				" 'drop_echo_tx_frame_after_msec' property, error: %d"
				", proper example: 'drop_echo_tx_frame_after_msec = <600>;'  "
				"will keep the default value: %u", -res, priv->max_tx_pending_time_msec);
	} else {
		priv->max_tx_pending_time_msec = val;
	}

	res = of_property_read_u32_index(iccan_node, "cmd_timeout_msec", 0, &val);
	if (res != 0) {
		netdev_warn(ndev, "failed to parse"
				" 'cmd_timeout_msec' property, error: %d"
				", proper example: 'cmd_timeout_msec = <400>;'  "
				"will keep the default value: %u", -res, priv->default_cmd_timeout);
	} else {
		priv->default_cmd_timeout = val; 
	}

	return 0;
}

// Probing the device against driver.
//
// DT fields recognized:
//		// Driver selector
//		compatible = "iccom_can";
//
//		// To define the ICCom device to use, use ONE of the following two lines:
//		iccom_dev = <&iccom0>;
//      iccom_dev_name = "iccom.0";
//
//      // mandatory, select the channel to use for data, normally one would
//		// just pick a random unoccupied channel
//      data_channel = <1234>;
//      // mandatory, select the channel to use for commands and events,
// 		// normally one would just pick a random unoccupied channel
//      ctl_channel = <6789>;
//
//		// optional: for how long (in milliseconds) to keep the TXed frames
//		// in the echo queue without TX confirmation before dropping them
//		// without confirmation
//		drop_echo_tx_frame_after_msec = <500>;
//
//		// optional: timeout after which we treat an unanswered command as "lost"
//		// in milliseconds
//		cmd_timeout_msec = <300>;
//
// NOTE: only if probing is successfull retains a ref to the iccom device (by means
//      or refcounter ++)
//////////////////////////////////////////////////////////////////////////////////////////////////// BEGIN
static int iccom_can_probe(struct platform_device *pdev)
{
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(pdev), return -EFAULT);

	dev_info(&pdev->dev, "probing an iccom CAN platform device with ID: %d\n"
			, pdev->id);

	struct device_node *iccan_node = dev_of_node(&pdev->dev);
	if (IS_ERR_OR_NULL(iccan_node)) {
		dev_err(&pdev->dev, "no iccom CAN DT node available\n");
		return -EINVAL;
	}

	struct platform_device *iccom_pdev = iccan_iccom_pdev_from_dt(pdev, iccan_node);
	if (IS_ERR_OR_NULL(iccom_pdev)) {
        iccan_node = NULL;
		dev_err(&pdev->dev, "unable to find target iccom platform device\n");
		return -ENODEV;
	}

	int res = 0;
	struct iccom_dev *iccom
			= (struct iccom_dev*)dev_get_drvdata(&iccom_pdev->dev);
	if (IS_ERR_OR_NULL(iccom)) {
		dev_err(&pdev->dev, "unable to get iccom device data of %s,"
                            " (not yet initialized?), deferring probe\n"
				, dev_name(&iccom_pdev->dev) ? dev_name(&iccom_pdev->dev) : "<unavailable>");
		res = -EPROBE_DEFER; 
		goto fail_unlink_iccom;
	}

    struct iccom_can_priv *priv = NULL;
	struct net_device *ndev = alloc_candev(sizeof(*priv), ICCOM_CAN_FIFO_DEPTH);
	if (IS_ERR_OR_NULL(ndev)) {
		dev_err(&pdev->dev, "failed to allocate candev, fifo depth: %d\n"
				, ICCOM_CAN_FIFO_DEPTH);
		res = -ENOMEM;
		goto fail_unlink_iccom;
	}
	priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), { res=-EFAULT; goto fail_free_candev; } );

	priv->iccom = iccom;
	priv->iccom_pdev = iccom_pdev;
	priv->data_ch = 0;
	priv->ctl_ch = 0;
	priv->tx_head = 0;
	priv->tx_tail = 0;
	priv->max_tx_pending_time_msec = 500;
	iccom_can_cmd_struct_init(ndev);
	priv->default_cmd_timeout = ICCOM_CAN_DEFAULT_CMD_TIMEOUT_MSEC;
	priv->ndev = ndev;
	mutex_init(&priv->tx_echo_mutex);
	timer_setup(&priv->tx_confirmation_timer, iccom_can_tx_cleanup_timeout_action, 0);
	INIT_WORK(&priv->tx_cleanup_work, iccom_can_tx_cleanup_timeout_work);

	res = iccom_can_apply_dt_config(ndev, iccan_node);
    iccan_node = NULL;
	if (res < 0) {
		dev_err(&pdev->dev, "incomplete/wrong DT config, aborting dev creation.\n");
		goto fail_stop_bottom;
	}

	ndev->netdev_ops = &iccom_can_netdev_ops;
	ndev->ethtool_ops = &iccom_can_ethtool_ops;
	ndev->sysfs_groups[0] = &iccom_can_dev_sysfs_extra_attr_group;
	ndev->irq = 0; // we'll set it to 0 and hope it works
	ndev->flags |= IFF_ECHO;
	priv->can.clock.freq = 0; // we'll set it to 0 and hope it works
	priv->can.bittiming_const = NULL;
	priv->can.bittiming = iccom_can_bittiming;
	priv->can.do_set_mode = iccom_can_do_set_mode;
	priv->can.do_get_berr_counter = NULL;
	priv->can.ctrlmode_supported = CAN_CTRLMODE_BERR_REPORTING;
	platform_set_drvdata(pdev, ndev);
	SET_NETDEV_DEV(ndev, &pdev->dev);

    // both ch enable the ICCom side IO ops

	res = iccom_set_channel_callback(priv->iccom, priv->ctl_ch
                , iccom_can_ctl_handler, ndev);
	if (res < 0) {
		netdev_err(ndev, "failed to bind the ctl channel to iccom ch %d, error %d\n"
				   , priv->ctl_ch, -res);
		goto fail_stop_bottom;
	}

	res = iccom_set_channel_callback(priv->iccom, priv->data_ch
                , iccom_can_data_handler, ndev);
	if (res < 0) {
		netdev_err(ndev, "failed to bind the data channel to iccom ch %d, error %d\n"
				   , priv->data_ch, -res);
		goto fail_stop_bottom;
	}

    // enables network IO ops
	res = register_candev(ndev);
	if (res) {
		dev_err(&pdev->dev, "register_candev() failed, error %d\n", -res);
		goto fail_stop_bottom;
	}

    // fully operational

	dev_info(&pdev->dev, "device registered (data ch: %u, ctl ch: %u)\n"
		    , priv->data_ch, priv->ctl_ch);

	return 0;

fail_stop_bottom:
    // NOTE: the net IO toward user-space is not running here,
    //      else we just return with success.
	iccom_remove_channel_callback_sync(priv->iccom, priv->data_ch);
	iccom_remove_channel_callback_sync(priv->iccom, priv->ctl_ch);
    // next two lines are protective for future if something changes in
    // startup sequence, currently they are not expected to have any effect
    // cause upper part was not launched
    timer_shutdown_sync(&priv->tx_confirmation_timer);
	cancel_work_sync(&priv->tx_cleanup_work);

    // all IO ops shall be stopped at this point already
	platform_set_drvdata(pdev, NULL);
	SET_NETDEV_DEV(ndev, NULL);

	mutex_destroy(&priv->tx_echo_mutex);

    iccom_can_cmd_struct_cleanup(priv->ndev);

	priv->ndev = NULL;
	priv->tx_head = 0;
	priv->tx_tail = 0;
	priv->iccom_pdev = NULL;
	priv->iccom = NULL;
fail_free_candev:
    priv = NULL;
	free_candev(ndev);
	ndev = NULL;
fail_unlink_iccom:
    iccom = NULL;
	put_device(&iccom_pdev->dev);
	iccom_pdev = NULL;
    iccan_node = NULL;

	return res;
}

// NOTE: the can.state is expected to be CAN_STATE_STOPPED when this function is called
// NOTE: by the time it is called the ICCom channel callbacks are already
//		disabled by iccom_can_stop(...) call
// RETURNS:
//		0: on success
//      <0: on failure, negated error code
static int iccom_can_remove(struct platform_device *pdev)
{
	struct net_device *ndev = platform_get_drvdata(pdev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return -ENODEV);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return -EINVAL);
	ICCOM_CAN_BUG(priv->can.state != CAN_STATE_STOPPED, return -EBUSY);

	unregister_candev(ndev);

	iccom_remove_channel_callback_sync(priv->iccom, priv->data_ch);
	iccom_remove_channel_callback_sync(priv->iccom, priv->ctl_ch);
	timer_shutdown_sync(&priv->tx_confirmation_timer);
	cancel_work_sync(&priv->tx_cleanup_work);

    // all IO ops stop here

	platform_set_drvdata(pdev, NULL);
	SET_NETDEV_DEV(ndev, NULL);

	mutex_destroy(&priv->tx_echo_mutex);
    iccom_can_cmd_struct_cleanup(priv->ndev);

	struct platform_device *iccom_pdev = priv->iccom_pdev;
	priv->ndev = NULL;
	priv->tx_head = 0;
	priv->tx_tail = 0;
	priv->iccom_pdev = NULL;
	priv->iccom = NULL;
	free_candev(ndev);
	ndev = NULL;

	put_device(&iccom_pdev->dev);
	iccom_pdev = NULL;

	return 0;
}

static int __maybe_unused iccom_can_suspend(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);

	if (!netif_running(ndev) || (priv->can.state == CAN_STATE_STOPPED)) {
		return 0;
	}

	netif_stop_queue(ndev);
	netif_device_detach(ndev);

	// in this case we will post the command but will not delay the suspend by waiting for
	// the confirmation
	int res = iccom_can_issue_cmd(ndev, ICCOM_CAN_CTL_CMD_TURN_OFF, 0, 0, false);
	if (res < 0) {
		netdev_err(ndev, "failed post stop cmd to backend, err: %d\n", -res);
	}

	can_change_state(ndev, NULL, CAN_STATE_SLEEPING, CAN_STATE_SLEEPING);

	return 0;
}

static int __maybe_unused iccom_can_resume(struct device *dev)
{
	struct net_device *ndev = dev_get_drvdata(dev);
	ICCOM_CAN_BUG_RAW(IS_ERR_OR_NULL(ndev), return 0);
	struct iccom_can_priv *priv = netdev_priv(ndev);
	ICCOM_CAN_BUG(IS_ERR_OR_NULL(priv), return 0);

	if (!netif_running(ndev)) {
		return 0;
	}

	int res = iccom_can_start(ndev);
	if (res) {
		return res;
	}

	netif_device_attach(ndev);
	netif_start_queue(ndev);

	return 0;
}

/* --------------------- MODULE HOUSEKEEPING SECTION ------------------- */

static const struct of_device_id iccom_can_of_table[] __maybe_unused = {
	{ .compatible = "iccom_can" },
	{ }
};
//MODULE_DEVICE_TABLE(of, iccom_can_of_table);

static SIMPLE_DEV_PM_OPS(iccom_can_pm_ops, iccom_can_suspend, iccom_can_resume);

static struct platform_driver iccom_can_driver = {
	.driver = {
		.name = ICCOM_CAN_DRV_NAME,
		.of_match_table = iccom_can_of_table,
		.pm = &iccom_can_pm_ops,
	},
	.probe = &iccom_can_probe,
	.remove = &iccom_can_remove,
};

static int __init iccom_can_module_init(void)
{
	pr_info("iccom_can: module loading ...");
	
	int ret = platform_driver_register(&iccom_can_driver);
	if (ret != 0) {
		pr_err("iccom_can: module: failed to register the platform"
				" driver for iccom_can, error: %d", ret);
		goto drv_reg_failed;
	}

	ret = class_register(&iccom_can_class);
	if (ret != 0) {
		pr_err("iccom_can: module: failed to register the iccom_can class");
		goto class_register_failed;
	}

	pr_info("iccom_can: module loaded");

	return 0;

class_register_failed:
	platform_driver_unregister(&iccom_can_driver);
drv_reg_failed:
	return ret;
}

static void __exit iccom_can_module_exit(void)
{
	pr_info("iccom_can: unloading module ...");

	class_unregister(&iccom_can_class);
	platform_driver_unregister(&iccom_can_driver);

	pr_info("iccom_can: sucessfully unloaded module");
}

module_init(iccom_can_module_init);
module_exit(iccom_can_module_exit);

MODULE_AUTHOR("Artem Gulyaev");
MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("CAN driver on top of ICCom bus");
/////////////////////////////////////////////////////////////////////////////////////  END
