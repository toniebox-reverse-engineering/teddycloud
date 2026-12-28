#include "error_text.h"
#include <sys/types.h>
#include <errno.h>
#include <string.h>
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

#include "core/net.h"
#include "core/ip.h"
#include "core/tcp.h"
#include "settings.h"
#include "platform.h"
#include "server_helpers.h"

typedef struct
{
    char *hostname;
    char *identification;
    char *username;
    char *password;
    char *topic;
    bool retain_will;

} mqtt_ctx_t;

#define MQTT_CLIENT_CONTEXT_PRIVATE mqtt_ctx_t *mqtt_ctx;

#include "mqtt/mqtt_client.h"
#include "tls.h"
#include "rand.h"

#include "home_assistant.h"
#include "debug.h"
#include "mutex_manager.h"
#include "mqtt.h"
#include "toniebox_state.h"

#define MQTT_BOX_INSTANCES 32
t_ha_info *mqtt_get_box(client_ctx_t *client_ctx);
t_ha_info ha_box_instances[MQTT_BOX_INSTANCES];
t_ha_info ha_server_instance;

bool_t mqttConnected = FALSE;
error_t error;
MqttClientContext mqtt_context;
bool mqtt_fail = false;

#define MQTT_TOPIC_STRING_LENGTH 128

typedef struct
{
    bool used;
    char *topic;
    char *payload;
} mqtt_tx_buffer;

#define MQTT_TX_BUFFERS 512
mqtt_tx_buffer mqtt_tx_buffers[MQTT_TX_BUFFERS];
/* The queue as taken over by mqtt_thread for sending; only that thread uses it,
   and it owns the topic and payload strings until they are sent. */
static mqtt_tx_buffer mqtt_tx_sending[MQTT_TX_BUFFERS];

typedef struct mqtt_subscription
{
    struct mqtt_subscription *next;
    char *topic;
} mqtt_subscription;

/* topics to subscribe to, protected by MUTEX_MQTT_TX_BUFFER as the queue above */
static mqtt_subscription *mqtt_subscriptions = NULL;

char *mqtt_settingname_clean(const char *str)
{
    int length = osStrlen(str) + 1;

    char *new_str = osAllocMem(length);
    if (new_str == NULL)
    {
        return NULL;
    }
    osStrcpy(new_str, str);

    for (int pos = 0; pos < osStrlen(new_str); pos++)
    {
        if (new_str[pos] == '.')
        {
            new_str[pos] = '-';
        }
    }

    return new_str;
}

char *mqtt_topic_str(const char *fmt, const char *param)
{
    const char *first_s = osStrstr(fmt, "%s");
    if (first_s == NULL)
    {
        return "none";
    }

    int length = osStrlen(fmt) + osStrlen(param) - 2;

    char *new_str = osAllocMem(length + 1);
    if (new_str == NULL)
    {
        return NULL;
    }
    osStrcpy(new_str, "%s");

    osSprintf(&new_str[2], &fmt[2], param);

    return new_str;
}

char *mqtt_prefix(const char *path, char *topic)
{
    static char buffer[MQTT_TOPIC_STRING_LENGTH];

    osSnprintf(buffer, sizeof(buffer), "%s/%s", topic, path);

    return buffer;
}

error_t mqtt_sendEvent(const char *eventname, const char *content, client_ctx_t *client_ctx)
{
    char topic[MQTT_TOPIC_STRING_LENGTH];

    osSnprintf(topic, sizeof(topic), "%s/event/%s", settings_get_string("mqtt.topic"), eventname);
    if (!mqtt_publish(topic, content))
    {
        mqtt_fail = true;
    }

    return NO_ERROR;
}

error_t mqtt_sendBoxEvent(const char *eventname, const char *content, client_ctx_t *client_ctx)
{
    t_ha_info *ha_box = mqtt_get_box(client_ctx);
    if (!ha_box)
    {
        return ERROR_FAILURE;
    }

    bool_t updated = false;
    settings_box_type boxIC = client_ctx->settings->internal.toniebox_firmware.boxIC;
    char hw[7 + 1];
    hw[0] = '\0';

    switch (boxIC)
    {
    case BOX_CC3200:
        osSnprintf(hw, sizeof(hw), "CC3200");
        break;
    case BOX_CC3235:
        osSnprintf(hw, sizeof(hw), "CC3235");
        break;
    case BOX_ESP32:
        osSnprintf(hw, sizeof(hw), "ESP32");
        break;
    case BOX_TB2:
        osSnprintf(hw, sizeof(hw), "TB2");
        break;
    case BOX_UNKNOWN:
        break;
    }
    if (osStrcmp(hw, ha_box->hw) != 0 && osStrlen(ha_box->hw) == 0)
    {
        osSnprintf(ha_box->hw, sizeof(ha_box->hw), "%s", hw);
        updated = true;
    }
    char *version = client_ctx->settings->internal.toniebox_firmware.rtnlFullVersion;
    time_t swUa = client_ctx->settings->internal.toniebox_firmware.uaVersionFirmware;
    char *swEsp = client_ctx->settings->internal.toniebox_firmware.uaEsp32Firmware;

    if (osStrlen(version) > 0 && osStrcmp(version, ha_box->sw) != 0 && osStrlen(ha_box->sw) == 0)
    {
        osSnprintf(ha_box->sw, sizeof(ha_box->sw), "%s", version);
        updated = true;
    }
    else if (osStrlen(version) == 0 && swUa > 0)
    {
        char sw[MAX_LEN];
        osSnprintf(sw, sizeof(sw), "%" PRIuTIME, swUa);
        if (osStrcmp(sw, ha_box->sw) != 0 && osStrlen(ha_box->sw) == 0)
        {
            osSnprintf(ha_box->sw, sizeof(ha_box->sw), "%s", sw);
            updated = true;
        }
    }
    else if (client_ctx->settings->internal.toniebox_firmware.uaEsp32Firmware != NULL)
    {
        if (osStrcmp(swEsp, ha_box->sw) != 0 && osStrlen(ha_box->sw) == 0)
        {
            osSnprintf(ha_box->sw, sizeof(ha_box->sw), "%s", swEsp);
            updated = true;
        }
    }

    if (updated)
    {
        ha_publish(ha_box);
        ha_transmit_all(ha_box);
    }

    char *topic = custom_asprintf("%%s/%s", eventname);
    ha_transmit_topic(ha_box, topic, content);
    osFreeMem(topic);
    return NO_ERROR;
}

/* Home Assistant says "online" here when it has connected to the broker (its birth message), which it
   does after a start. It has lost the entities and their states by then, so they are sent again right
   away instead of with the next round up to a minute later. */
#define MQTT_HA_STATUS_TOPIC "homeassistant/status"
/* Home Assistant subscribes to the state of an entity a moment after it got to know the entity, and
   nothing here is retained: a state sent right behind its entity can be lost. So there is a second round. */
#define MQTT_HA_RESEND_ROUNDS 2
#define MQTT_HA_RESEND_DELAY_MS 5000
/* set by the callback, which runs on mqtt_thread, and taken by that thread */
static bool_t mqtt_ha_online = false;
/* The rounds that are left, the instance that is next (0 is the server, then the boxes) and when the
   round started or may start. One instance with each pass of mqtt_thread, as the queue does not hold all at once. */
static uint8_t mqtt_ha_resend_rounds = 0;
static int mqtt_ha_resend_pos = 0;
static systime_t mqtt_ha_resend_since = 0;
static systime_t mqtt_ha_resend_delay = 0;

void mqttTestPublishCallback(MqttClientContext *context,
                             const char_t *topic, const uint8_t *message, size_t length,
                             bool_t dup, MqttQosLevel qos, bool_t retain, uint16_t packetId)
{
    // Debug message
    TRACE_INFO("packet received...\r\n");
    TRACE_INFO("  Dup: %d\r\n", dup ? 1 : 0);
    TRACE_INFO("  QoS: %d\r\n", qos ? 1 : 0);
    TRACE_INFO("  Retain: %d\r\n", retain ? 1 : 0);
    TRACE_INFO("  Packet Identifier: %u\r\n", packetId);
    TRACE_INFO("  Topic: %s\r\n", topic);
    TRACE_INFO("  Message (%" PRIuSIZE " bytes):  '%.*s'\r\n", length, (int)length, (char *)message);

    char *payload = osAllocMem(length + 1);
    osMemcpy(payload, message, length);
    payload[length] = 0;

    if (!osStrcmp(topic, MQTT_HA_STATUS_TOPIC) && !osStrcmp(payload, "online"))
    {
        mqtt_ha_online = true;
    }

    mutex_lock(MUTEX_MQTT_BOX);
    for (int pos = 0; pos < MQTT_BOX_INSTANCES; pos++)
    {
        if (ha_box_instances[pos].initialized)
        {
            ha_received(&ha_box_instances[pos], (char *)topic, (const char *)payload);
        }
    }
    mutex_unlock(MUTEX_MQTT_BOX);
    ha_received(&ha_server_instance, (char *)topic, (const char *)payload);

    osFreeMem(payload);
}

/**
 * @brief Publishes an MQTT message by placing it into a transmission buffer.
 *
 * This function attempts to queue an MQTT message for transmission based on the topic and content provided.
 * The function looks for an available slot in the transmission buffer or tries to find an existing message
 * with the same topic. If a message with the same topic is found:
 *  - If the content matches and it is the last message in queue, the message is considered already queued.
 *  - If the content does not match and the topic has been seen more than twice, the existing message's content
 *    is replaced to reduce traffic.
 *
 * Note: The function ensures thread-safety by acquiring and releasing a mutex during the buffer operations.
 *
 * @param item_topic The topic of the MQTT message.
 * @param content The content (payload) of the MQTT message.
 * @return Returns true if the message was successfully queued or is already in the queue, otherwise false.
 */
bool mqtt_publish(const char *item_topic, const char *content)
{
    int entries = 0;
    bool success = false;

    mutex_lock(MUTEX_MQTT_TX_BUFFER);
    for (int pos = 0; pos < MQTT_TX_BUFFERS; pos++)
    {
        if (!mqtt_tx_buffers[pos].used)
        {
            /* found the first empty slot */
            if (success)
            {
                /* was the content already queued before? */
                break;
            }
            /* new content to send */
            mqtt_tx_buffers[pos].topic = strdup(item_topic);
            mqtt_tx_buffers[pos].payload = strdup(content);
            mqtt_tx_buffers[pos].used = true;
            success = true;
            break;
        }
        else if (!osStrcmp(mqtt_tx_buffers[pos].topic, item_topic))
        {
            /* topic matches, assume content differs */
            success = false;

            if (!osStrcmp(mqtt_tx_buffers[pos].payload, content))
            {
                /* content matched */
                success = true;
            }
            else if (++entries > 2)
            {
                /* when seen more than twice, replace the last one to reduce traffic */
                osFreeMem(mqtt_tx_buffers[pos].payload);
                mqtt_tx_buffers[pos].payload = strdup(content);
                mqtt_tx_buffers[pos].used = true;
                success = true;
                break;
            }
        }
    }
    mutex_unlock(MUTEX_MQTT_TX_BUFFER);

    return success;
}

/**
 * @brief Queues a topic for mqtt_thread to subscribe to.
 *
 * Only mqtt_thread may use the MQTT client: a box that is new gets its topics in its own HTTP thread, and two
 * threads waiting for an answer of the broker read the same socket at the same time.
 */
bool mqtt_subscribe(const char *item_topic)
{
    mqtt_subscription *subscription = osAllocMem(sizeof(mqtt_subscription));
    char *topic = strdup(item_topic);
    if (subscription == NULL || topic == NULL)
    {
        osFreeMem(subscription);
        osFreeMem(topic);
        return false;
    }
    subscription->topic = topic;

    mutex_lock(MUTEX_MQTT_TX_BUFFER);
    subscription->next = mqtt_subscriptions;
    mqtt_subscriptions = subscription;
    mutex_unlock(MUTEX_MQTT_TX_BUFFER);

    return true;
}

/* Takes the queue over and, if connected, subscribes to its topics. Only for mqtt_thread, and without a lock held:
   waiting for the broker may run mqttTestPublishCallback, which takes them. */
static void mqtt_process_subscriptions(bool subscribe)
{
    mutex_lock(MUTEX_MQTT_TX_BUFFER);
    mqtt_subscription *subscription = mqtt_subscriptions;
    mqtt_subscriptions = NULL;
    mutex_unlock(MUTEX_MQTT_TX_BUFFER);

    while (subscription != NULL)
    {
        mqtt_subscription *next = subscription->next;
        if (subscribe)
        {
            error_t err = mqttClientSubscribe(&mqtt_context, subscription->topic, MQTT_QOS_LEVEL_2, NULL);
            if (err != NO_ERROR)
            {
                TRACE_WARNING("Failed to subscribe to '%s': %s\r\n", subscription->topic, error2text(err));
            }
        }
        osFreeMem(subscription->topic);
        osFreeMem(subscription);
        subscription = next;
    }
}

/**
 * @brief TLS initialization callback for MQTT
 * @param[in] context Pointer to the MQTT client context
 * @param[in] tlsContext Pointer to the TLS context
 * @return Error code
 */
error_t mqttTlsInitCallback(MqttClientContext *context, TlsContext *tlsContext)
{
    error_t error = NO_ERROR;
    bool insecure = settings_get_bool("mqtt.tls_insecure");

    // Set PRNG (required for TLS)
    error = tlsSetPrng(tlsContext, rand_get_algo(), rand_get_context());
    if (error)
    {
        TRACE_ERROR("MQTT TLS: Failed to set PRNG\r\n");
        return error;
    }

    // Set client mode
    error = tlsSetConnectionEnd(tlsContext, TLS_CONNECTION_END_CLIENT);
    if (error)
    {
        TRACE_ERROR("MQTT TLS: Failed to set connection end\r\n");
        return error;
    }

    // Set server name for SNI (Server Name Indication)
    const char *hostname = settings_get_string("mqtt.hostname");
    if (hostname && strlen(hostname) > 0)
    {
        error = tlsSetServerName(tlsContext, hostname);
        if (error)
        {
            TRACE_WARNING("MQTT TLS: Failed to set server name for SNI\r\n");
        }
        else
        {
            TRACE_INFO("MQTT TLS: SNI set to %s\r\n", hostname);
        }
    }

    // Skip verification if insecure mode
    if (insecure)
    {
        TRACE_WARNING("MQTT TLS: Certificate verification DISABLED (insecure mode)\r\n");
        // Don't load CA cert and don't verify
        return NO_ERROR;
    }

    // Load CA certificate if specified
    const char *caFile = settings_get_string("mqtt.tls_ca_file");
    if (caFile && strlen(caFile) > 0)
    {
        TRACE_INFO("MQTT TLS: Loading CA certificate from %s\r\n", caFile);

        // Open and read CA certificate file using standard C I/O
        FILE *fp = fopen(caFile, "rb");
        if (fp)
        {
            // Get file size
            fseek(fp, 0, SEEK_END);
            long pemCertLen = ftell(fp);
            fseek(fp, 0, SEEK_SET);

            if (pemCertLen > 0)
            {
                char *pemCert = osAllocMem(pemCertLen + 1);
                if (pemCert)
                {
                    size_t bytesRead = fread(pemCert, 1, pemCertLen, fp);
                    pemCert[bytesRead] = '\0';

                    error = tlsSetTrustedCaList(tlsContext, pemCert, bytesRead);
                    osFreeMem(pemCert);

                    if (error)
                    {
                        TRACE_ERROR("MQTT TLS: Failed to set trusted CA list (error %d)\r\n", error);
                        fclose(fp);
                        return error;
                    }
                    TRACE_INFO("MQTT TLS: CA certificate loaded (%ld bytes)\r\n", pemCertLen);
                }
            }
            fclose(fp);
        }
        else
        {
            TRACE_WARNING("MQTT TLS: Could not open CA file: %s\r\n", caFile);
        }
    }
    else
    {
        TRACE_WARNING("MQTT TLS: No CA certificate specified!\r\n");
    }

    return NO_ERROR;
}

error_t mqttConnect(MqttClientContext *mqtt_context)
{
    error_t error = NO_ERROR;

    mqttClientInit(mqtt_context);
    mqttClientSetVersion(mqtt_context, MQTT_VERSION_3_1_1);

    // Check if TLS is enabled
    if (settings_get_bool("mqtt.tls_enabled"))
    {
        TRACE_INFO("MQTT: Using TLS transport\r\n");
        mqttClientSetTransportProtocol(mqtt_context, MQTT_TRANSPORT_PROTOCOL_TLS);
        mqttClientRegisterTlsInitCallback(mqtt_context, mqttTlsInitCallback);
    }
    else
    {
        TRACE_INFO("MQTT: Using plain TCP transport\r\n");
        mqttClientSetTransportProtocol(mqtt_context, MQTT_TRANSPORT_PROTOCOL_TCP);
    }

    mqttClientRegisterPublishCallback(mqtt_context, mqttTestPublishCallback);

    mqttClientSetTimeout(mqtt_context, 20000);
    mqttClientSetKeepAlive(mqtt_context, 30);
    const char *server = mqtt_context->mqtt_ctx->hostname;
    uint32_t port = settings_get_unsigned("mqtt.port");

    mqttClientSetIdentifier(mqtt_context, mqtt_context->mqtt_ctx->identification);
    mqttClientSetAuthInfo(mqtt_context, mqtt_context->mqtt_ctx->username, mqtt_context->mqtt_ctx->password);
    mqttClientSetWillMessage(mqtt_context, mqtt_prefix("status", mqtt_context->mqtt_ctx->topic), "offline", 7, MQTT_QOS_LEVEL_2, mqtt_context->mqtt_ctx->retain_will);

    do
    {
        TRACE_INFO("Connect to '%s'\r\n", server);
        void *resolve_ctx = resolve_host(server);
        if (!resolve_ctx)
        {
            TRACE_ERROR("Failed to resolve ipv4 address!\r\n");
            return ERROR_FAILURE;
        }

        /* ToDo: this code seems to have gone through all IP addresses for that host, but doesn't do that anymore */
        int pos = 0;
        do
        {
            IpAddr mqttIp;
            if (!resolve_get_ip(resolve_ctx, pos, &mqttIp))
            {
                TRACE_ERROR("Failed to connect to MQTT server!\r\n");
                return ERROR_FAILURE;
            }
            char_t host[129];

            ipv4AddrToString(mqttIp.ipv4Addr, host);
            TRACE_INFO("  trying IP: %s\n", host);

            error = mqttClientConnect(mqtt_context, &mqttIp, port, TRUE);
        } while (0);

        if (error)
        {
            TRACE_ERROR("Failed to connect to MQTT: %s\r\n", error2text(error));
            break;
        }

        error = mqttClientSubscribe(mqtt_context, mqtt_prefix("*", mqtt_context->mqtt_ctx->topic), MQTT_QOS_LEVEL_2, NULL);
        if (error)
            break;

        error = mqttClientPublish(mqtt_context, mqtt_prefix("status", mqtt_context->mqtt_ctx->topic), "online", 6, MQTT_QOS_LEVEL_2, mqtt_context->mqtt_ctx->retain_will, NULL);
        if (error)
            break;

    } while (0);

    if (error)
    {
        mqttClientClose(mqtt_context);
    }

    return error;
}

void mqtt_free_settings(mqtt_ctx_t *mqtt_ctx)
{
    if (mqtt_ctx->hostname)
    {
        osFreeMem(mqtt_ctx->hostname);
    }
    if (mqtt_ctx->identification)
    {
        osFreeMem(mqtt_ctx->identification);
    }
    if (mqtt_ctx->username)
    {
        osFreeMem(mqtt_ctx->username);
    }
    if (mqtt_ctx->password)
    {
        osFreeMem(mqtt_ctx->password);
    }
    if (mqtt_ctx->topic)
    {
        osFreeMem(mqtt_ctx->topic);
    }
    osMemset(&mqtt_ctx, 0x00, sizeof(mqtt_ctx));
}

void mqtt_get_settings(mqtt_ctx_t *mqtt_ctx)
{
    mqtt_free_settings(mqtt_ctx);

    mqtt_ctx->hostname = strdup(settings_get_string("mqtt.hostname"));
    mqtt_ctx->identification = strdup(settings_get_string("mqtt.identification"));
    mqtt_ctx->username = strdup(settings_get_string("mqtt.username"));
    mqtt_ctx->password = strdup(settings_get_string("mqtt.password"));
    mqtt_ctx->topic = strdup(settings_get_string("mqtt.topic"));
    mqtt_ctx->retain_will = settings_get_bool("mqtt.retain_will");
}

typedef struct
{
    /* the box's settings are looked up by this: deleting a box moves the ones after it to other overlays */
    char unique_id[MAX_LEN];
    /* The overlay the box had with its last request. A stream stays with the state of
       the overlay it was started on, so this is where one is stopped. */
    uint8_t stream_overlay_id;
    /* the Online state that was published last, to publish it again when it changes */
    bool_t online_known;
    bool_t online_sent;
    /* when the box had a connection last, as seen here: reloading the settings resets the box's own time */
    time_t last_seen;
} mqtt_box_cmd_ctx_t;

static mqtt_box_cmd_ctx_t mqtt_box_cmd_contexts[MQTT_BOX_INSTANCES];

/* The overlay the box has now, 0 when it was deleted */
static uint8_t mqtt_box_overlay(const mqtt_box_cmd_ctx_t *cmd_ctx)
{
    return get_overlay_id(cmd_ctx->unique_id);
}

/* A box is online while it has a connection open. It is reported offline only
   after it had none for this long, so that a reconnect does not show up as
   offline and online again. */
#define MQTT_BOX_OFFLINE_DELAY_S 10

static void mqtt_box_online_publish(t_ha_info *ha_info, mqtt_box_cmd_ctx_t *cmd_ctx, bool_t changes_only)
{
    time_t now = time(NULL);
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id > 0 && get_settings_id(overlay_id)->internal.online)
    {
        cmd_ctx->last_seen = now;
    }
    /* a time in the future is from before the clock was set back */
    bool_t online = cmd_ctx->last_seen > 0 && cmd_ctx->last_seen <= now && now <= cmd_ctx->last_seen + MQTT_BOX_OFFLINE_DELAY_S;

    if (changes_only && cmd_ctx->online_known && cmd_ctx->online_sent == online)
    {
        return;
    }
    char topic[sizeof(ha_info->base_topic) + sizeof("/Online")];
    osSnprintf(topic, sizeof(topic), "%s/Online", ha_info->base_topic);
    if (mqtt_publish(topic, online ? "ON" : "OFF"))
    {
        cmd_ctx->online_known = true;
        cmd_ctx->online_sent = online;
    }
    else
    {
        /* the queue is full, try again with the next round */
        cmd_ctx->online_known = false;
    }
}

void mqtt_thread(void *arg)
{
    (void)arg; // unused but Alpines compiler complains if arg is missing.
    uint32_t errors = 0;
    uint32_t retry_delay_ms = 5000;
    const uint32_t RETRY_DELAY_INIT_MS = 5000;
    const uint32_t RETRY_DELAY_MAX_MS = 60000;
    mqtt_ctx_t mqtt_ctx;
    osMemset(&mqtt_ctx, 0x00, sizeof(mqtt_ctx));

    mqtt_context.mqtt_ctx = &mqtt_ctx;

    while (!settings_get_bool("internal.exit"))
    {
        if (!settings_get_bool("mqtt.enabled"))
        {
            if (mqttConnected)
            {
                TRACE_INFO("Disconnecting (disabled by setting)\r\n");
                mqttClientClose(&mqtt_context);
                mqttConnected = FALSE;
            }

            osDelayTask(MQTT_CLIENT_DEFAULT_TIMEOUT);
            continue;
        }

        if (!mqttConnected)
        {
            mqtt_get_settings(mqtt_context.mqtt_ctx);

            error = mqttConnect(&mqtt_context);
            if (error)
            {
                errors++;
                TRACE_WARNING("Connection attempt #%" PRIu32 " failed, retrying in %" PRIu32 "ms\r\n", errors, retry_delay_ms);

                if (errors >= 10 && get_settings()->mqtt.disable_on_error)
                {
                    TRACE_ERROR("%" PRIu32 " consecutive failures (disable_on_error is set, but MQTT will keep retrying)\r\n", errors);
                }

                osDelayTask(retry_delay_ms);

                /* exponential backoff: double delay up to max */
                if (retry_delay_ms < RETRY_DELAY_MAX_MS)
                {
                    retry_delay_ms *= 2;
                    if (retry_delay_ms > RETRY_DELAY_MAX_MS)
                    {
                        retry_delay_ms = RETRY_DELAY_MAX_MS;
                    }
                }
                continue;
            }

            TRACE_INFO("Connected to broker successfully\r\n");
            if (errors > 0)
            {
                TRACE_INFO("Reconnected after %" PRIu32 " failed attempt(s)\r\n", errors);
            }
            mqttConnected = TRUE;
            mqtt_fail = false;
            errors = 0;
            retry_delay_ms = RETRY_DELAY_INIT_MS;

            /* what was queued without a connection is part of the topics below */
            mqtt_process_subscriptions(false);
            mutex_lock(MUTEX_MQTT_BOX);
            for (int pos = 0; pos < MQTT_BOX_INSTANCES; pos++)
            {
                if (ha_box_instances[pos].initialized)
                {
                    ha_connected(&ha_box_instances[pos]);
                }
            }
            mutex_unlock(MUTEX_MQTT_BOX);
            ha_connected(&ha_server_instance);
            mqtt_subscribe(MQTT_HA_STATUS_TOPIC);
        }
        error = NO_ERROR;
        error = mqttClientTask(&mqtt_context, 500);

        if (error || mqtt_fail)
        {
            TRACE_WARNING("Connection lost (error=%s, mqtt_fail=%s), reconnecting...\r\n",
                          error ? error2text(error) : "none", mqtt_fail ? "true" : "false");
            mqttClientClose(&mqtt_context);
            mqttConnected = FALSE;
            mqtt_fail = false;
            retry_delay_ms = RETRY_DELAY_INIT_MS;
            osDelayTask(retry_delay_ms);
        }

        if (mqttConnected)
        {
            mqtt_process_subscriptions(true);
        }

        /* process buffered Tx actions. A publish may run mqttTestPublishCallback
           on this thread while it waits for the acknowledgement, and the
           callback queues its answers through mqtt_publish, which takes
           MUTEX_MQTT_TX_BUFFER. The mutex is not recursive, so it must not be
           held across the publish: the queue is taken over under the lock and
           sent without it. */
        mutex_lock(MUTEX_MQTT_TX_BUFFER);
        osMemcpy(mqtt_tx_sending, mqtt_tx_buffers, sizeof(mqtt_tx_buffers));
        osMemset(mqtt_tx_buffers, 0x00, sizeof(mqtt_tx_buffers));
        mutex_unlock(MUTEX_MQTT_TX_BUFFER);
        for (int pos = 0; pos < MQTT_TX_BUFFERS; pos++)
        {
            if (mqtt_tx_sending[pos].used)
            {
                mqttClientPublish(&mqtt_context, mqtt_tx_sending[pos].topic, mqtt_tx_sending[pos].payload, osStrlen(mqtt_tx_sending[pos].payload), settings_get_unsigned("mqtt.qosLevel"), false, NULL);
                osFreeMem(mqtt_tx_sending[pos].topic);
                osFreeMem(mqtt_tx_sending[pos].payload);
                mqtt_tx_sending[pos].used = false;
            }
        }

        if (mqtt_ha_online)
        {
            mqtt_ha_online = false;
            TRACE_INFO("Home Assistant is online, sending the entities and their states again\r\n");
            /* for mqtt.retain_will off: the entities are unavailable without it */
            mqtt_publish(mqtt_prefix("status", mqtt_context.mqtt_ctx->topic), "online");
            mqtt_ha_resend_rounds = MQTT_HA_RESEND_ROUNDS;
            mqtt_ha_resend_pos = 0;
            mqtt_ha_resend_since = osGetSystemTime();
            mqtt_ha_resend_delay = 0;
        }
        /* the instance whose round of ha_loop is due with this pass, -1 for none */
        int ha_resend = -1;
        if (mqtt_ha_resend_rounds > 0 && (systime_t)(osGetSystemTime() - mqtt_ha_resend_since) >= mqtt_ha_resend_delay)
        {
            ha_resend = mqtt_ha_resend_pos++;
            if (ha_resend == 0)
            {
                ha_server_instance.next_publish_time = 0;
            }
        }

        mutex_lock(MUTEX_MQTT_BOX);
        /* boxes that are not set up have nothing to send: go on to the next one that is */
        while (ha_resend > 0 && ha_resend <= MQTT_BOX_INSTANCES && !ha_box_instances[ha_resend - 1].initialized)
        {
            ha_resend = mqtt_ha_resend_pos++;
        }
        if (ha_resend > MQTT_BOX_INSTANCES)
        {
            /* this round is through */
            mqtt_ha_resend_rounds--;
            mqtt_ha_resend_pos = 0;
            mqtt_ha_resend_since = osGetSystemTime();
            mqtt_ha_resend_delay = MQTT_HA_RESEND_DELAY_MS;
        }
        for (int pos = 0; pos < MQTT_BOX_INSTANCES; pos++)
        {
            if (ha_box_instances[pos].initialized)
            {
                if (ha_resend == pos + 1)
                {
                    ha_box_instances[pos].next_publish_time = 0;
                }
                /* ha_loop sends the states once a minute only, a box going online or offline is sent right away */
                mqtt_box_online_publish(&ha_box_instances[pos], &mqtt_box_cmd_contexts[pos], true);
                ha_loop(&ha_box_instances[pos]);
            }
        }
        mutex_unlock(MUTEX_MQTT_BOX);
        ha_loop(&ha_server_instance);
    }

    mqtt_free_settings(mqtt_context.mqtt_ctx);
}

void mqtt_publish_string(const char *name, const char *value)
{
    char path_buffer[128];

    osSnprintf(path_buffer, sizeof(path_buffer), name, settings_get_string("mqtt.topic"));

    if (!mqtt_publish(path_buffer, value))
    {
        mqtt_fail = true;
    }
}

void mqtt_publish_float(const char *name, float value)
{
    char path_buffer[128];
    char buffer[32];

    osSnprintf(path_buffer, sizeof(path_buffer), name, settings_get_string("mqtt.topic"));
    osSnprintf(buffer, sizeof(buffer), "%0.4f", value);

    if (!mqtt_publish(path_buffer, buffer))
    {
        mqtt_fail = true;
    }
}

void mqtt_publish_int(const char *name, uint32_t value)
{
    char path_buffer[128];
    char buffer[32];

    if (value == 0x7FFFFFFF)
    {
        return;
    }
    osSnprintf(path_buffer, sizeof(path_buffer), name, settings_get_string("mqtt.topic"));
    osSnprintf(buffer, sizeof(buffer), "%u", value);

    if (!mqtt_publish(path_buffer, buffer))
    {
        mqtt_fail = true;
    }
}

void mqtt_publish_settings()
{
    int index = 0;
    do
    {
        setting_item_t *s = settings_get(index);
        if (!s)
        {
            break;
        }
        if (s->internal)
        {
            index++;
            continue;
        }

        char *name = mqtt_settingname_clean(s->option_name);
        char *status_topic = mqtt_topic_str("%s/%s/status", name);

        switch (s->type)
        {
        case TYPE_BOOL:
            mqtt_publish_string(status_topic, (*(bool *)s->ptr) ? "TRUE" : "FALSE");
            break;
        case TYPE_FLOAT:
            mqtt_publish_float(status_topic, *(float *)s->ptr);
            break;
        case TYPE_HEX:
        case TYPE_UNSIGNED:
            mqtt_publish_int(status_topic, *(uint32_t *)s->ptr);
            break;
        case TYPE_SIGNED:
            mqtt_publish_int(status_topic, *(uint32_t *)s->ptr);
            break;
        case TYPE_STRING:
            mqtt_publish_string(status_topic, *(char **)s->ptr);
            break;
        default:
            break;
        }
        index++;

        osFreeMem(name);
        osFreeMem(status_topic);
    } while (1);
}

void mqtt_settings_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    setting_item_t *s = ctx;
    const char *status_topic = entity->stat_t;

    if (!s || !status_topic)
    {
        return;
    }

    // TODO allow overlays
    switch (s->type)
    {
    case TYPE_BOOL:
        mqtt_publish_string(status_topic, (*(bool *)s->ptr) ? "TRUE" : "FALSE");
        break;
    case TYPE_FLOAT:
        mqtt_publish_float(status_topic, *(float *)s->ptr);
        break;
    case TYPE_HEX:
    case TYPE_UNSIGNED:
        mqtt_publish_int(status_topic, *(uint32_t *)s->ptr);
        break;
    case TYPE_SIGNED:
        mqtt_publish_int(status_topic, *(uint32_t *)s->ptr);
        break;
    case TYPE_STRING:
        mqtt_publish_string(status_topic, *(char **)s->ptr);
        break;
    default:
        break;
    }
}

void mqtt_settings_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    setting_item_t *s = ctx;
    if (!s)
    {
        return;
    }

    // TODO allow overlays
    switch (s->type)
    {
    case TYPE_BOOL:
        settings_set_bool(s->option_name, !osStrcasecmp(payload, "TRUE"));
        break;
    case TYPE_FLOAT:
    {
        float val;
        sscanf(payload, "%f", &val);
        settings_set_float(s->option_name, val);
        break;
    }
    case TYPE_HEX:
    {
        uint32_t val = strtoul(payload, NULL, 16);
        settings_set_unsigned(s->option_name, val);
        break;
    }
    case TYPE_UNSIGNED:
    {
        uint32_t val;
        sscanf(payload, "%u", &val);
        settings_set_unsigned(s->option_name, val);
        break;
    }
    case TYPE_SIGNED:
    {
        int32_t val;
        sscanf(payload, "%d", &val);
        settings_set_signed(s->option_name, val);
        break;
    }
    case TYPE_STRING:
    {
        settings_set_string(s->option_name, payload);
        break;
    }
    default:
        break;
    }
}

void mqtt_box_online_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    mqtt_box_online_publish(ha_info, cmd_ctx, false);
}

void mqtt_box_cmd_stop_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    TRACE_INFO("Received stop command for overlay %" PRIu8 "\r\n", cmd_ctx->stream_overlay_id);
    tbs_cmd_stop(cmd_ctx->stream_overlay_id);
}

void mqtt_box_cmd_vol_spk_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx || !payload)
    {
        return;
    }
    uint32_t val = (uint32_t)atoi(payload);
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    TRACE_INFO("Received volLimitSpk=%" PRIu32 " for overlay %" PRIu8 "\r\n", val, overlay_id);
    tbs_cmd_set_vol_limit_spk(overlay_id, val);
}

void mqtt_box_cmd_vol_spk_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id == 0)
    {
        return;
    }
    settings_t *settings = get_settings_id(overlay_id);
    char buf[12];
    osSnprintf(buf, sizeof(buf), "%" PRIu32, settings->toniebox.max_vol_spk);
    ha_transmit(ha_info, entity, buf);
}

void mqtt_box_cmd_vol_hdp_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx || !payload)
    {
        return;
    }
    uint32_t val = (uint32_t)atoi(payload);
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    TRACE_INFO("Received volLimitHdp=%" PRIu32 " for overlay %" PRIu8 "\r\n", val, overlay_id);
    tbs_cmd_set_vol_limit_hdp(overlay_id, val);
}

void mqtt_box_cmd_vol_hdp_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id == 0)
    {
        return;
    }
    settings_t *settings = get_settings_id(overlay_id);
    char buf[12];
    osSnprintf(buf, sizeof(buf), "%" PRIu32, settings->toniebox.max_vol_hdp);
    ha_transmit(ha_info, entity, buf);
}

void mqtt_box_cmd_led_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx || !payload)
    {
        return;
    }
    uint32_t val = (uint32_t)atoi(payload);
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    TRACE_INFO("Received led=%" PRIu32 " for overlay %" PRIu8 "\r\n", val, overlay_id);
    tbs_cmd_set_led(overlay_id, val);
}

void mqtt_box_cmd_led_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id == 0)
    {
        return;
    }
    settings_t *settings = get_settings_id(overlay_id);
    char buf[12];
    osSnprintf(buf, sizeof(buf), "%" PRIu32, settings->toniebox.led);
    ha_transmit(ha_info, entity, buf);
}

void mqtt_box_cmd_slap_en_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx || !payload)
    {
        return;
    }
    bool enabled = !osStrcasecmp(payload, "TRUE");
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    TRACE_INFO("Received slapEnabled=%s for overlay %" PRIu8 "\r\n", enabled ? "true" : "false", overlay_id);
    tbs_cmd_set_slap_enabled(overlay_id, enabled);
}

void mqtt_box_cmd_slap_en_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id == 0)
    {
        return;
    }
    settings_t *settings = get_settings_id(overlay_id);
    ha_transmit(ha_info, entity, settings->toniebox.slap_enabled ? "TRUE" : "FALSE");
}

void mqtt_box_cmd_slap_dir_rx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx, const char *payload)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx || !payload)
    {
        return;
    }
    bool back_left = !osStrcasecmp(payload, "TRUE");
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    TRACE_INFO("Received slapDir=%s for overlay %" PRIu8 "\r\n", back_left ? "back-left" : "forw-left", overlay_id);
    tbs_cmd_set_slap_dir(overlay_id, back_left);
}

void mqtt_box_cmd_slap_dir_tx(t_ha_info *ha_info, const t_ha_entity *entity, void *ctx)
{
    mqtt_box_cmd_ctx_t *cmd_ctx = (mqtt_box_cmd_ctx_t *)ctx;
    if (!cmd_ctx)
    {
        return;
    }
    uint8_t overlay_id = mqtt_box_overlay(cmd_ctx);
    if (overlay_id == 0)
    {
        return;
    }
    settings_t *settings = get_settings_id(overlay_id);
    ha_transmit(ha_info, entity, settings->toniebox.slap_back_left ? "TRUE" : "FALSE");
}

error_t mqtt_init_box(t_ha_info *ha_box_instance, client_ctx_t *client_ctx)
{
    t_ha_entity entity;
    const char *box_id = client_ctx->state->box.id;
    const char *box_name = client_ctx->state->box.name;

    if (!box_id)
    {
        box_id = "NULL";
    }
    if (!box_name)
    {
        box_name = "NULL";
    }

    if (client_ctx->settings->internal.overlayNumber == 0)
    {
        TRACE_INFO("Skipping client '%s' (cn: '%s')\r\n", box_name, box_id);
        return ERROR_ABORTED; // Skip clients without an overlay / box
    }
    const char *overlay_unique_id = client_ctx->settings->internal.overlayUniqueId;
    if (!overlay_unique_id || overlay_unique_id[0] == '\0')
    {
        /* the settings are being loaded again, the box is registered with its next event */
        return ERROR_ABORTED;
    }

    ha_setup(ha_box_instance);
    osSnprintf(ha_box_instance->name, sizeof(ha_box_instance->name), "%s", box_name);
    osSnprintf(ha_box_instance->id, sizeof(ha_box_instance->id), "%s_Box_%s", settings_get_string("mqtt.topic"), box_id);
    osSnprintf(ha_box_instance->base_topic, sizeof(ha_box_instance->base_topic), "%s/box/%s", settings_get_string("mqtt.topic"), box_id);
    osSprintf(ha_box_instance->mf, "%s", "tonies");
    osSprintf(ha_box_instance->mdl, "%s", "Toniebox");
    osStrcpy(ha_box_instance->via, ha_server_instance.id);
    osStrcpy(ha_box_instance->hw, "");
    osStrcpy(ha_box_instance->sw, "");
    osStrcpy(ha_box_instance->availability_topic, ha_server_instance.availability_topic); // TODO for each box individually
    TRACE_INFO("Registered new box '%s' (cn: '%s')\r\n", box_name, box_id);
    TRACE_INFO("Using base path '%s' and id '%s'\r\n", ha_box_instance->base_topic, ha_box_instance->id);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "TagInvalid";
    entity.name = "Tag Invalid";
    entity.type = ha_sensor;
    entity.stat_t = "%s/TagInvalid";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "TagValid";
    entity.name = "Tag Valid";
    entity.type = ha_sensor;
    entity.stat_t = "%s/TagValid";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "VolUp";
    entity.name = "Volume Up";
    entity.type = ha_event;
    entity.event_types = "pressed;double-pressed;triple-pressed";
    entity.stat_t = "%s/VolUp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "VolDown";
    entity.name = "Volume Down";
    entity.type = ha_event;
    entity.event_types = "pressed;double-pressed;triple-pressed";
    entity.stat_t = "%s/VolDown";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "CloudRequest";
    entity.name = "Cloud Request";
    entity.type = ha_sensor;
    entity.stat_t = "%s/CloudRequest";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "BoxTilt";
    entity.name = "Box Tilt";
    entity.type = ha_sensor;
    entity.stat_t = "%s/BoxTilt";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "KnockForward";
    entity.name = "Knock Forward";
    entity.type = ha_event;
    entity.event_types = "triggered";
    entity.stat_t = "%s/KnockForward";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "KnockBackward";
    entity.name = "Knock Backward";
    entity.type = ha_event;
    entity.event_types = "triggered";
    entity.stat_t = "%s/KnockBackward";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "TiltForward";
    entity.name = "Tilt Forward";
    entity.type = ha_event;
    entity.event_types = "triggered";
    entity.stat_t = "%s/TiltForward";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "TiltBackward";
    entity.name = "Tilt Backward";
    entity.type = ha_event;
    entity.event_types = "triggered";
    entity.stat_t = "%s/TiltBackward";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "Playback";
    entity.name = "Playback";
    entity.type = ha_sensor;
    entity.stat_t = "%s/Playback";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "VolumeLevel";
    entity.name = "Volume Level";
    entity.type = ha_sensor;
    entity.stat_t = "%s/VolumeLevel";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "VolumedB";
    entity.name = "Volume dB";
    entity.type = ha_sensor;
    entity.stat_t = "%s/VolumedB";
    entity.unit_of_meas = "dB";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "Charger";
    entity.name = "Charger";
    entity.type = ha_binary_sensor;
    entity.stat_t = "%s/Charger";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastSeen";
    entity.name = "LastSeen";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastSeen";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudTime";
    entity.name = "LastCloudTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudOtaTime";
    entity.name = "LastCloudOtaTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudOtaTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudClaimTime";
    entity.name = "LastCloudClaimTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudClaimTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudContentTime";
    entity.name = "LastCloudContentTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudContentTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudFreshnessCheckTime";
    entity.name = "LastCloudFreshnessCheckTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudFreshnessCheckTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "LastCloudResetTime";
    entity.name = "LastCloudResetTime";
    entity.type = ha_sensor;
    entity.stat_t = "%s/LastCloudResetTime";
    entity.dev_class = "timestamp";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "ContentAudioId";
    entity.name = "Content Audio Id";
    entity.type = ha_sensor;
    entity.stat_t = "%s/ContentAudioId";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "ContentTitle";
    entity.name = "Content Title";
    entity.type = ha_sensor;
    entity.stat_t = "%s/ContentTitle";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "ContentDuration";
    entity.name = "Content Duration";
    entity.type = ha_sensor;
    entity.dev_class = "duration";
    entity.unit_of_meas = "s";
    entity.stat_t = "%s/ContentDuration";
    ha_add(ha_box_instance, &entity);

    memset(&entity, 0x00, sizeof(entity));
    entity.id = "ContentPicture";
    entity.name = "Content Picture";
    entity.type = ha_image;
    entity.url_t = "%s/ContentPicture";
    ha_add(ha_box_instance, &entity);

    int cmd_ctx_idx = (int)(ha_box_instance - ha_box_instances);
    if (cmd_ctx_idx >= 0 && cmd_ctx_idx < MQTT_BOX_INSTANCES)
    {
        mqtt_box_cmd_contexts[cmd_ctx_idx].online_known = false;
        mqtt_box_cmd_contexts[cmd_ctx_idx].stream_overlay_id = client_ctx->settings->internal.overlayNumber;
        osSnprintf(mqtt_box_cmd_contexts[cmd_ctx_idx].unique_id, sizeof(mqtt_box_cmd_contexts[cmd_ctx_idx].unique_id), "%s", overlay_unique_id);
        /* a box is registered by a request of its own, the server notices its connection a moment later */
        mqtt_box_cmd_contexts[cmd_ctx_idx].last_seen = time(NULL);
        mqtt_box_cmd_ctx_t *cmd_ctx = &mqtt_box_cmd_contexts[cmd_ctx_idx];

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "Online";
        entity.name = "Online";
        entity.type = ha_binary_sensor;
        entity.dev_class = "connectivity";
        entity.ent_cat = "diagnostic";
        entity.stat_t = "%s/Online";
        entity.transmit = mqtt_box_online_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdStop";
        entity.name = "Stop Stream";
        entity.type = ha_button;
        entity.cmd_t = "%s/CmdStop/set";
        entity.received = mqtt_box_cmd_stop_rx;
        entity.received_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdVolLimitSpk";
        entity.name = "Speaker Volume Limit";
        entity.type = ha_number;
        entity.cmd_t = "%s/CmdVolLimitSpk/set";
        entity.stat_t = "%s/CmdVolLimitSpk";
        entity.min = 0;
        entity.max = 3;
        entity.mode = "slider";
        entity.ic = "mdi:volume-high";
        entity.received = mqtt_box_cmd_vol_spk_rx;
        entity.received_ctx = cmd_ctx;
        entity.transmit = mqtt_box_cmd_vol_spk_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdVolLimitHdp";
        entity.name = "Headphone Volume Limit";
        entity.type = ha_number;
        entity.cmd_t = "%s/CmdVolLimitHdp/set";
        entity.stat_t = "%s/CmdVolLimitHdp";
        entity.min = 0;
        entity.max = 3;
        entity.mode = "slider";
        entity.ic = "mdi:headphones";
        entity.received = mqtt_box_cmd_vol_hdp_rx;
        entity.received_ctx = cmd_ctx;
        entity.transmit = mqtt_box_cmd_vol_hdp_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdLed";
        entity.name = "LED Mode";
        entity.type = ha_number;
        entity.cmd_t = "%s/CmdLed/set";
        entity.stat_t = "%s/CmdLed";
        entity.min = 0;
        entity.max = 2;
        entity.mode = "slider";
        entity.ic = "mdi:led-on";
        entity.received = mqtt_box_cmd_led_rx;
        entity.received_ctx = cmd_ctx;
        entity.transmit = mqtt_box_cmd_led_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdSlapEnabled";
        entity.name = "Slap to Skip";
        entity.type = ha_switch;
        entity.cmd_t = "%s/CmdSlapEnabled/set";
        entity.stat_t = "%s/CmdSlapEnabled";
        entity.ic = "mdi:gesture-tap";
        entity.received = mqtt_box_cmd_slap_en_rx;
        entity.received_ctx = cmd_ctx;
        entity.transmit = mqtt_box_cmd_slap_en_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);

        memset(&entity, 0x00, sizeof(entity));
        entity.id = "CmdSlapDirection";
        entity.name = "Slap Direction";
        entity.type = ha_switch;
        entity.cmd_t = "%s/CmdSlapDirection/set";
        entity.stat_t = "%s/CmdSlapDirection";
        entity.ic = "mdi:swap-horizontal";
        entity.received = mqtt_box_cmd_slap_dir_rx;
        entity.received_ctx = cmd_ctx;
        entity.transmit = mqtt_box_cmd_slap_dir_tx;
        entity.transmit_ctx = cmd_ctx;
        ha_add(ha_box_instance, &entity);
    }

    return NO_ERROR;
}

t_ha_info *mqtt_get_box(client_ctx_t *client_ctx)
{
    t_ha_info *ret = NULL;

    const char *box_id = client_ctx->state->box.id;

    char *name = custom_asprintf("%s_Box_%s", settings_get_string("mqtt.topic"), box_id);

    mutex_lock(MUTEX_MQTT_BOX);
    for (int pos = 0; pos < MQTT_BOX_INSTANCES; pos++)
    {
        if (ha_box_instances[pos].initialized && !osStrcasecmp(name, ha_box_instances[pos].id))
        {
            ret = &ha_box_instances[pos];
            /* Deleting a box moves the ones after it to other overlays. A request that was
               already running then still points to the overlay the box had, which may be
               empty or another box's by now. */
            const char *common_name = client_ctx->settings->commonName;
            const char *unique_id = client_ctx->settings->internal.overlayUniqueId;
            if (client_ctx->settings->internal.overlayNumber > 0 &&
                common_name && box_id && !osStrcmp(common_name, box_id) &&
                unique_id && unique_id[0] != '\0')
            {
                osSnprintf(mqtt_box_cmd_contexts[pos].unique_id, sizeof(mqtt_box_cmd_contexts[pos].unique_id), "%s", unique_id);
                mqtt_box_cmd_contexts[pos].stream_overlay_id = client_ctx->settings->internal.overlayNumber;
            }
            break;
        }
    }
    if (!ret)
    {
        for (int pos = 0; pos < MQTT_BOX_INSTANCES; pos++)
        {
            if (!ha_box_instances[pos].initialized)
            {
                if (mqtt_init_box(&ha_box_instances[pos], client_ctx) == NO_ERROR)
                {
                    ret = &ha_box_instances[pos];
                    ha_connected(ret);
                }
                break;
            }
        }
    }
    mutex_unlock(MUTEX_MQTT_BOX);
    osFreeMem(name);
    return ret;
}

void mqtt_init()
{
    OsTaskParameters taskParams;
    taskParams.priority = 0;
    taskParams.stackSize = 1024;

    osCreateTask("MQTT", &mqtt_thread, NULL, &taskParams);

    t_ha_entity entity;

    ha_setup(&ha_server_instance);
    osStrcpy(ha_server_instance.name, settings_get_string("hass.name"));
    osStrcpy(ha_server_instance.id, settings_get_string("hass.id"));
    osStrcpy(ha_server_instance.base_topic, settings_get_string("mqtt.topic"));
    osStrcpy(ha_server_instance.availability_topic, (const char *)mqtt_prefix("status", ha_server_instance.base_topic));

    for (size_t index = 0; index < settings_get_size(); index++)
    {
        setting_item_t *s = settings_get(index);
        if (s->internal)
        {
            continue;
        }
        memset(&entity, 0x00, sizeof(entity));

        char *name = mqtt_settingname_clean(s->option_name);
        entity.id = name;
        entity.name = custom_asprintf("%s - %s", s->option_name, s->label ? s->label : s->option_name);
        entity.stat_t = mqtt_topic_str("%s/%s/status", name);
        entity.cmd_t = mqtt_topic_str("%s/%s/command", name);
        entity.transmit = &mqtt_settings_tx;
        entity.transmit_ctx = s;
        entity.received = &mqtt_settings_rx;
        entity.received_ctx = s;

        entity.type = ha_unused;
        switch (s->type)
        {
        case TYPE_BOOL:
            entity.type = ha_switch;
            break;
        case TYPE_FLOAT:
            entity.type = ha_number;
            entity.min = s->min.float_value;
            entity.max = s->max.float_value;
            break;
        case TYPE_HEX:
        case TYPE_UNSIGNED:
            entity.type = ha_number;
            entity.min = s->min.unsigned_value;
            entity.max = s->max.unsigned_value;
            break;
        case TYPE_SIGNED:
            entity.type = ha_number;
            entity.min = s->min.signed_value;
            entity.max = s->max.signed_value;
            break;
        case TYPE_STRING:
            entity.type = ha_text;
            break;
        default:
            break;
        }
        if (entity.type != ha_unused)
        {
            ha_add(&ha_server_instance, &entity);
        }
    };
}
