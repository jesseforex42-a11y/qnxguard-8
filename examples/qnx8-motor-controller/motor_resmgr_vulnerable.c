/*
 * QNX Neutrino 8.0 Reference Example (INTENTIONALLY VULNERABLE — for QNXGuard 8.0 Audit Demo)
 * Demonstrates common real-time safety, IPC, driver I/O, and privilege defects caught before target deploy.
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/mman.h>
#include <sys/neutrino.h>

typedef struct {
    int32_t torque_nm;
    uint32_t sequence;
} motor_cmd_t;

static pthread_mutex_t g_motor_lock;

static const struct sigevent *legacy_motor_isr(void *area, int id) {
    (void)area;
    (void)id;
    return NULL;
}

int main(void) {
    /* DEFECT QNX-IPC-02: Missing PTHREAD_PRIO_INHERIT protocol */
    pthread_mutex_init(&g_motor_lock, NULL);

    /* DEFECT QNX-RESMGR-01: World-writable 0666 /dev/motor0 actuator */
    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0666, NULL, NULL);

    /* DEFECT QNX-MEM-02: Missing ThreadCtl(_NTO_TCTL_IO_PRIV, 0) & MAP_FAILED check */
    volatile uint32_t *regs = mmap_device_memory(NULL, 4096, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, 0xFE000000ULL);
    regs[0] = 0x1;

    /* DEFECT QNX-MEM-01: Kernel-mode InterruptAttach() instead of InterruptAttachEvent() */
    int intr_id = InterruptAttach(11, legacy_motor_isr, NULL, 0, 0);
    (void)intr_id;

    /* DEFECT QNX-PPS-01: Blocking open() on /pps object */
    int pps_fd = open("/pps/robotics/motor_state", O_RDONLY);
    (void)pps_fd;

    /* DEFECT QNX-SCHED-01: Kernel-tier thread priority 254 */
    struct sigevent ev;
    SIGEV_PULSE_INIT(&ev, 0, 254, _PULSE_CODE_MINAVAIL, 0);

    int chid = ChannelCreate(0);
    motor_cmd_t cmd;

    while (1) {
        /* DEFECT QNX-MEM-01: Dynamic malloc inside real-time IPC loop */
        void *scratch = malloc(256);

        /* DEFECT QNX-IPC-01: MsgReceive without checking rcvid == 0 pulse before MsgReply */
        int rcvid = MsgReceive(chid, &cmd, sizeof(cmd), NULL);
        /* DEFECT QNX-SLOG-01: Blocking printf on UART console */
        printf("Received torque=%d seq=%u\n", cmd.torque_nm, cmd.sequence);
        MsgReply(rcvid, EOK, &cmd, sizeof(cmd));

        /* DEFECT QNX-IPC-03: Unbounded MsgSend without TimerTimeout */
        int status = 0;
        MsgSend(1, &cmd, sizeof(cmd), &status, sizeof(status));
        free(scratch);
    }
    return 0;
}
