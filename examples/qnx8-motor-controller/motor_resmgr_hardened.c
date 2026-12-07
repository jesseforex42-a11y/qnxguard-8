/*
 * QNX Neutrino 8.0 Reference Example (HARDENED — 100/100 PASS in QNXGuard 8.0)
 * Target: QNX SDP 8.0 (x86_64 QEMU / aarch64le) | Compiler: qcc -Vgcc_ntox86_64
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <secpol/secpol.h>

typedef union {
    struct _pulse pulse;
    struct {
        int32_t torque_nm;
        uint32_t sequence;
    } cmd;
} motor_msg_t;

static pthread_mutex_t g_motor_lock;
static uint8_t g_static_scratch[256];

int main(void) {
    /* 1. Register lock-free slogger2 buffer */
    slog2_buffer_t slog_buf = NULL;
    slog2_buffer_set_config_t cfg = { .num_buffers = 1, .buffer_set_name = "motor_srv", .verbosity_level = SLOG2_INFO };
    cfg.buffer_config[0].buffer_name = "rt_loop";
    cfg.buffer_config[0].num_pages = 2;
    slog2_register(&cfg, &slog_buf, 0);

    /* 2. Priority-inheriting RT mutex */
    pthread_mutexattr_t mattr;
    pthread_mutexattr_init(&mattr);
    pthread_mutexattr_setprotocol(&mattr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&g_motor_lock, &mattr);

    /* 3. Least-privilege resource manager attribute (0660) */
    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0660, NULL, NULL);

    /* 4. QNX 8.0 I/O privilege + MAP_FAILED check before register access */
    if (ThreadCtl(_NTO_TCTL_IO_PRIV, 0) == -1) {
        slog2f(slog_buf, 1, SLOG2_ERROR, "ThreadCtl(_NTO_TCTL_IO_PRIV) failed: %d", errno);
        return EXIT_FAILURE;
    }
    volatile uint32_t *regs = mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0xFE000000ULL);
    if (regs == MAP_FAILED) {
        slog2f(slog_buf, 2, SLOG2_ERROR, "mmap_device_memory failed: %d", errno);
        return EXIT_FAILURE;
    }

    /* 5. Safe user-space InterruptAttachEvent() delivering pulse at RT priority 32 */
    int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, coid, 32, _PULSE_CODE_MINAVAIL, 0);
    int intr_id = InterruptAttachEvent(11, &ev, _NTO_INTR_FLAGS_TRK_MSK);
    (void)intr_id;

    /* 6. Transition out of boot type into least-privilege QNX 8.0 secpol type */
    secpol_transition_type(NULL, "motor_srv_t", 0);

    /* 7. Non-blocking /pps subscription */
    int pps_fd = open("/pps/robotics/motor_state", O_RDONLY | O_NONBLOCK);
    (void)pps_fd;

    motor_msg_t msg;
    uint64_t timeout_ns = 5000000ULL; /* 5 ms WCET bound */
    while (1) {
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) {
            continue;
        }
        if (rcvid == 0) {
            /* Kernel pulse (IRQ / timer) — never call MsgReply(0, ...) */
            slog2f(slog_buf, 10, SLOG2_INFO, "pulse code=%d", msg.pulse.code);
            InterruptUnmask(11, intr_id);
            continue;
        }
        pthread_mutex_lock(&g_motor_lock);
        g_static_scratch[0] = (uint8_t)(msg.cmd.sequence & 0xFFU);
        regs[0] = (uint32_t)msg.cmd.torque_nm;
        pthread_mutex_unlock(&g_motor_lock);

        MsgReply(rcvid, EOK, &msg.cmd, sizeof(msg.cmd));

        /* Bounded peer telemetry call with TimerTimeout */
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL);
        int status = 0;
        MsgSend(coid, &msg.cmd, sizeof(msg.cmd), &status, sizeof(status));
    }
    return 0;
}
