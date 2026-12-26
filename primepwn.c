
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>

#include <libirecovery.h>

static int first_device = 1;

static const char *get_mode_name(enum irecv_mode mode)
{
    switch (mode) {
        case IRECV_K_DFU_MODE:
            return "dfu";
        case IRECV_K_PORT_DFU_MODE:
            return "port-dfu";
        case IRECV_K_RECOVERY_MODE_1:
        case IRECV_K_RECOVERY_MODE_2:
        case IRECV_K_RECOVERY_MODE_3:
        case IRECV_K_RECOVERY_MODE_4:
            return "recovery";
        case IRECV_K_WTF_MODE:
            return "wtf";
        default:
            return "unknown";
    }
}

static void json_string(const char *value)
{
    const unsigned char *p;

    if (!value) {
        printf("null");
        return;
    }

    putchar('"');

    for (p = (const unsigned char *)value; *p; p++) {
        switch (*p) {
            case '"':  printf("\\\""); break;
            case '\\': printf("\\\\"); break;
            case '\b': printf("\\b"); break;
            case '\f': printf("\\f"); break;
            case '\n': printf("\\n"); break;
            case '\r': printf("\\r"); break;
            case '\t': printf("\\t"); break;
            default:
                if (*p < 0x20)
                    printf("\\u%04x", *p);
            else
                putchar(*p);
        }
    }

    putchar('"');
}

static void device_callback(
    const irecv_device_event_t *event,
    void *user_data)
{
    const struct irecv_device_info *info;
    irecv_client_t client = NULL;
    irecv_device_t device = NULL;
    irecv_error_t result;

    (void)user_data;

    if (!event || event->type != IRECV_DEVICE_ADD)
        return;

    info = event->device_info;

    if (!info)
        return;

    /*
     * Resolve the device model using its ECID.
     * This opens the specific device, avoiding ambiguity
     * when multiple devices are connected.
     */
    if (info->have_ecid) {
        result = irecv_open_with_ecid(&client, info->ecid);

        if (result == IRECV_E_SUCCESS && client) {
            irecv_devices_get_device_by_client(client, &device);
        }
    }

    if (!first_device)
        putchar(',');

    first_device = 0;

    printf("{\"mode\":");
    json_string(get_mode_name(event->mode));

    printf(",\"status\":\"connected\"");

    printf(",\"ecid\":");
    if (info->have_ecid)
        printf("\"%" PRIu64 "\"", info->ecid);
    else
        printf("null");

    printf(",\"cpid\":");
    if (info->have_cpid)
        printf("\"%x\"", info->cpid);
    else
        printf("null");

    printf(",\"bdid\":");
    if (info->have_bdid)
        printf("\"%x\"", info->bdid);
    else
        printf("null");

    printf(",\"product_type\":");
    json_string(device ? device->product_type : NULL);

    printf(",\"hardware_model\":");
    json_string(device ? device->hardware_model : NULL);

    printf(",\"display_name\":");
    json_string(device ? device->display_name : NULL);

    printf("}");
    fflush(stdout);

    if (client)
        irecv_close(client);
}

int main(void)
{
    irecv_device_event_context_t context = NULL;
    irecv_error_t result;
    struct timespec delay;

    printf("[");

    result = irecv_device_event_subscribe(
        &context, device_callback, NULL);

    if (result != IRECV_E_SUCCESS) {
        fprintf(stderr, "libirecovery: %s\n",
                irecv_strerror(result));
        printf("]\n");
        return 1;
    }

    /*
     * Allow the event handler to enumerate already-connected
     * devices and deliver their ADD events.
     */
    delay.tv_sec = 0;
    delay.tv_nsec = 500000000L;
    nanosleep(&delay, NULL);

    irecv_device_event_unsubscribe(context);

    printf("]\n");

    return 0;
}
