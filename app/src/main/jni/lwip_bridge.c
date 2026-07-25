// WARNING FOR FUTURE VIEWERS!
// This file is completely vibecoded, but it seems to work :3

#include <jni.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/time.h>
#include <errno.h>
#include <android/log.h>
#include <pthread.h>

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

#define TAG "lwIP_Bridge"
#define MAX_CONNS 256
#define LOCAL_PROXY_PORT 7998

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)
#ifdef DEBUG_BRIDGE
  #define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, TAG, __VA_ARGS__)
#else
  #define LOGD(...) do {} while(0)
#endif

static struct netif tun_netif;
static int tun_fd = -1;
static int is_running = 0;

static pthread_mutex_t lwip_mutex = PTHREAD_MUTEX_INITIALIZER;

static jclass helper_class_ref = NULL;
static jmethodID protect_method_id = NULL;
static JavaVM *jvm_ref = NULL;

typedef struct {
    struct tcp_pcb *pcb;
    int real_fd;
    int state; // 0: Closed, 1: Connecting to Proxy, 2: Waiting for 200 response, 4: Connected (Relaying)
    char dest_ip[16];
    uint16_t dest_port;

    uint8_t to_real_buf[32768];
    int to_real_len;
    int connect_req_len;

    uint8_t from_real_buf[32768];
    int from_real_len;
} tcp_bridge_t;

static tcp_bridge_t conns[MAX_CONNS];

u32_t sys_now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (u32_t)(tv.tv_sec * 1000LL + tv.tv_usec / 1000LL);
}

static JNIEnv* get_jni_env(void) {
    JNIEnv *env = NULL;
    if (jvm_ref == NULL) return NULL;
    jint res = (*jvm_ref)->GetEnv(jvm_ref, (void**)&env, JNI_VERSION_1_6);
    if (res == JNI_EDETACHED) {
        (*jvm_ref)->AttachCurrentThread(jvm_ref, (void**)&env, NULL);
    }
    return env;
}

static void protect_socket_fd(int fd) {
    if (helper_class_ref != NULL && protect_method_id != NULL && fd >= 0) {
        JNIEnv *env = get_jni_env();
        if (env != NULL) {
            (*env)->CallStaticVoidMethod(env, helper_class_ref, protect_method_id, (jint)fd);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env);
            }
        }
    }
}

static void close_bridge(tcp_bridge_t *cb, const char *reason) {
    if (cb == NULL || cb->state == 0) return;
    LOGI("Closing tunnel to %s:%d (Reason: %s)", cb->dest_ip, cb->dest_port, reason);

    if (cb->real_fd >= 0) {
        close(cb->real_fd);
        cb->real_fd = -1;
    }
    if (cb->pcb != NULL) {
        tcp_arg(cb->pcb, NULL);
        tcp_recv(cb->pcb, NULL);
        tcp_err(cb->pcb, NULL);
        tcp_sent(cb->pcb, NULL);
        if (tcp_close(cb->pcb) != ERR_OK) {
            tcp_abort(cb->pcb);
        }
        cb->pcb = NULL;
    }
    cb->state = 0;
    cb->to_real_len = 0;
    cb->from_real_len = 0;
}

static err_t tun_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    if (tun_fd < 0) return ERR_IF;

    if (p->next == NULL) {
        if (write(tun_fd, p->payload, p->len) < 0) {
            return ERR_IF;
        }
    } else {
        uint8_t write_buf[16384];
        if (p->tot_len > sizeof(write_buf)) {
            return ERR_MEM;
        }
        pbuf_copy_partial(p, write_buf, p->tot_len, 0);
        if (write(tun_fd, write_buf, p->tot_len) < 0) {
            return ERR_IF;
        }
    }
    return ERR_OK;
}

static err_t lwip_tcp_recv_cb(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    tcp_bridge_t *cb = (tcp_bridge_t *)arg;
    if (cb == NULL || cb->state == 0) {
        if (p != NULL) pbuf_free(p);
        return ERR_VAL;
    }

    if (p == NULL) {
        close_bridge(cb, "Client closed connection (FIN received)");
        return ERR_OK;
    }

    LOGD("lwIP layer: Received %d bytes from client (Target: %s:%d)", p->tot_len, cb->dest_ip, cb->dest_port);

    if (cb->to_real_len + p->tot_len <= (int)sizeof(cb->to_real_buf)) {
        pbuf_copy_partial(p, cb->to_real_buf + cb->to_real_len, p->tot_len, 0);
        cb->to_real_len += p->tot_len;
        tcp_recved(pcb, p->tot_len);
        pbuf_free(p);
        return ERR_OK;
    } else {
        pbuf_free(p);
        return ERR_MEM;
    }
}

static void lwip_tcp_err_cb(void *arg, err_t err) {
    tcp_bridge_t *cb = (tcp_bridge_t *)arg;
    if (cb != NULL) {
        cb->pcb = NULL;
        char reason[64];
        snprintf(reason, sizeof(reason), "lwIP TCP error callback (err=%d)", err);
        close_bridge(cb, reason);
    }
}

static err_t tcp_accept_callback(void *arg, struct tcp_pcb *newpcb, err_t err) {
    if (err != ERR_OK || newpcb == NULL) return ERR_VAL;

    tcp_bridge_t *cb = NULL;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].state == 0) {
            cb = &conns[i];
            break;
        }
    }

    if (cb == NULL) {
        LOGE("No free slots. Dropping connection.");
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    cb->pcb = newpcb;
    ipaddr_ntoa_r(&newpcb->local_ip, cb->dest_ip, sizeof(cb->dest_ip));
    cb->dest_port = newpcb->local_port;

    cb->to_real_len = snprintf((char*)cb->to_real_buf, sizeof(cb->to_real_buf),
                               "CONNECT %s:%d HTTP/1.1\r\n\r\n", cb->dest_ip, cb->dest_port);
    cb->connect_req_len = cb->to_real_len;
    cb->from_real_len = 0;

    LOGI("Accepted virtual connection targeting %s:%d", cb->dest_ip, cb->dest_port);

    cb->real_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (cb->real_fd < 0) {
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    // DO NOT call protect_socket_fd(cb->real_fd) here!
    // Localhost (127.0.0.1) connections must remain on the loopback interface.

    fcntl(cb->real_fd, F_SETFL, O_NONBLOCK);

    tcp_arg(newpcb, cb);
    tcp_recv(newpcb, lwip_tcp_recv_cb);
    tcp_err(newpcb, lwip_tcp_err_cb);

    struct sockaddr_in proxy_addr;
    memset(&proxy_addr, 0, sizeof(proxy_addr));
    proxy_addr.sin_family = AF_INET;
    proxy_addr.sin_port = htons(LOCAL_PROXY_PORT);
    proxy_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    connect(cb->real_fd, (struct sockaddr *)&proxy_addr, sizeof(proxy_addr));
    cb->state = 1;

    return ERR_OK;
}

static err_t tun_netif_init(struct netif *netif) {
    netif->name[0] = 't';
    netif->name[1] = 'n';
    netif->output = tun_output;
    return ERR_OK;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    jvm_ref = vm;

    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_4) != JNI_OK) {
        return JNI_ERR;
    }

    jclass local_class = (*env)->FindClass(env, "io/github/gohoski/wolfius/VpnCompatHelper");
    if (local_class != NULL) {
        helper_class_ref = (jclass)(*env)->NewGlobalRef(env, local_class);
        if (helper_class_ref != NULL) {
            protect_method_id = (*env)->GetStaticMethodID(env, helper_class_ref, "protect", "(I)V");
        }
    }

    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }

    return JNI_VERSION_1_4;
}

JNIEXPORT void JNICALL
Java_io_github_gohoski_wolfius_LwipBridge_nativeInitLwIP(JNIEnv *env, jclass clazz, jint fd) {
    pthread_mutex_lock(&lwip_mutex);

    (*env)->GetJavaVM(env, &jvm_ref);

    tun_fd = fd;
    is_running = 1;
    memset(conns, 0, sizeof(conns));

    lwip_init();

    ip4_addr_t ipaddr, netmask, gw;
    IP4_ADDR(&ipaddr, 10, 0, 0, 3);
    IP4_ADDR(&netmask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 10, 0, 0, 3);

    netif_add(&tun_netif, &ipaddr, &netmask, &gw, (void *)(intptr_t)fd, tun_netif_init, ip_input);
    netif_set_up(&tun_netif);
    netif_set_link_up(&tun_netif);
    netif_set_default(&tun_netif);

    struct tcp_pcb *listen_pcb_443 = tcp_new();
    if (listen_pcb_443 != NULL) {
        if (tcp_bind(listen_pcb_443, IP_ADDR_ANY, 443) == ERR_OK) {
            listen_pcb_443 = tcp_listen(listen_pcb_443);
            tcp_accept(listen_pcb_443, tcp_accept_callback);
            LOGI("lwIP Interceptor listening on port 443");
        }
    }

    struct tcp_pcb *listen_pcb_80 = tcp_new();
    if (listen_pcb_80 != NULL) {
        if (tcp_bind(listen_pcb_80, IP_ADDR_ANY, 80) == ERR_OK) {
            listen_pcb_80 = tcp_listen(listen_pcb_80);
            tcp_accept(listen_pcb_80, tcp_accept_callback);
            LOGI("lwIP Interceptor listening on port 80");
        }
    }

    pthread_mutex_unlock(&lwip_mutex);
}

JNIEXPORT void JNICALL
Java_io_github_gohoski_wolfius_LwipBridge_nativeInputPacket(JNIEnv *env, jclass clazz, jbyteArray data, jint len) {
    if (!is_running) return;

    jbyte *bytes = (*env)->GetByteArrayElements(env, data, NULL);
    if (bytes == NULL) return;

    pthread_mutex_lock(&lwip_mutex);

    struct pbuf *p = pbuf_alloc(PBUF_RAW, len, PBUF_POOL);
    if (p != NULL) {
        pbuf_take(p, bytes, len);
        if (tun_netif.input(p, &tun_netif) != ERR_OK) {
            pbuf_free(p);
        }
    }

    pthread_mutex_unlock(&lwip_mutex);
    (*env)->ReleaseByteArrayElements(env, data, bytes, JNI_ABORT);
}

JNIEXPORT void JNICALL
Java_io_github_gohoski_wolfius_LwipBridge_nativeProcessLwIPPackets(JNIEnv *env, jclass clazz) {
    if (!is_running) return;

    fd_set read_fds;
    fd_set write_fds;
    FD_ZERO(&read_fds);
    FD_ZERO(&write_fds);

    int max_fd = -1;

    pthread_mutex_lock(&lwip_mutex);
    for (int i = 0; i < MAX_CONNS; i++) {
        tcp_bridge_t *cb = &conns[i];
        if (cb->state > 0 && cb->real_fd >= 0) {
            if (cb->from_real_len < (int)sizeof(cb->from_real_buf)) {
                FD_SET(cb->real_fd, &read_fds);
            }
            if (cb->state == 1 || cb->state == 2 || (cb->state == 4 && cb->to_real_len > 0)) {
                FD_SET(cb->real_fd, &write_fds);
            }
            if (cb->real_fd > max_fd) max_fd = cb->real_fd;
        }
    }
    pthread_mutex_unlock(&lwip_mutex);

    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 10000; // 10ms

    int result = 0;
    if (max_fd >= 0) {
        result = select(max_fd + 1, &read_fds, &write_fds, NULL, &tv);
    } else {
        usleep(10000);
    }

    if (result > 0 || max_fd < 0) {
        pthread_mutex_lock(&lwip_mutex);

        if (result > 0) {
            for (int i = 0; i < MAX_CONNS; i++) {
                tcp_bridge_t *cb = &conns[i];
                if (cb->state == 0 || cb->real_fd < 0) continue;

                if (FD_ISSET(cb->real_fd, &write_fds)) {
                    if (cb->state == 1) {
                        int error = 0;
                        socklen_t len = sizeof(error);
                        getsockopt(cb->real_fd, SOL_SOCKET, SO_ERROR, &error, &len);
                        if (error == 0) {
                            cb->state = 2;
                        } else {
                            close_bridge(cb, "getsockopt connection error");
                            continue;
                        }
                    }

                    if (cb->state == 2 && cb->connect_req_len > 0) {
                        ssize_t sent = write(cb->real_fd, cb->to_real_buf, cb->connect_req_len);
                        if (sent > 0) {
                            LOGD("Bridge layer: Wrote %zd bytes (CONNECT) to Java proxy", sent);
                            memmove(cb->to_real_buf, cb->to_real_buf + sent, cb->to_real_len - sent);
                            cb->to_real_len -= sent;
                            cb->connect_req_len -= sent;
                        } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            close_bridge(cb, "write CONNECT failed");
                            continue;
                        }
                    }

                    if (cb->state == 4 && cb->to_real_len > 0) {
                        ssize_t sent = write(cb->real_fd, cb->to_real_buf, cb->to_real_len);
                        if (sent > 0) {
                            LOGD("Bridge layer: Wrote %zd bytes (handshake/data) to Java proxy", sent);
                            memmove(cb->to_real_buf, cb->to_real_buf + sent, cb->to_real_len - sent);
                            cb->to_real_len -= sent;
                        } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            close_bridge(cb, "write relay failed");
                            continue;
                        }
                    }
                }

                if (FD_ISSET(cb->real_fd, &read_fds)) {
                    if (cb->state == 2) {
                        uint8_t resp_buf[256];
                        ssize_t recved = read(cb->real_fd, resp_buf, sizeof(resp_buf) - 1);
                        if (recved > 0) {
                            resp_buf[recved] = '\0';
                            if (strstr((char*)resp_buf, "200") != NULL || strstr((char*)resp_buf, "\r\n\r\n") != NULL) {
                                cb->state = 4;
                            }
                        } else if (recved == 0 || (recved < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                            close_bridge(cb, "Proxy closed/failed during CONNECT handshake");
                            continue;
                        }
                    } else {
                        int remaining = (int)sizeof(cb->from_real_buf) - cb->from_real_len;
                        ssize_t recved = read(cb->real_fd, cb->from_real_buf + cb->from_real_len, remaining);
                        if (recved > 0) {
                            LOGD("Bridge layer: Read %zd bytes (response) from Java proxy", recved);
                            cb->from_real_len += recved;
                        } else if (recved == 0) {
                            close_bridge(cb, "Proxy closed connection (EOF received)");
                            continue;
                        } else if (recved < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                            char reason[64];
                            snprintf(reason, sizeof(reason), "Socket read failed (errno=%d)", errno);
                            close_bridge(cb, reason);
                            continue;
                        }
                    }
                }

               if (cb->state == 4 && cb->from_real_len > 0 && cb->pcb != NULL) {
                   u16_t snd_buf_space = tcp_sndbuf(cb->pcb);
                   int to_write = cb->from_real_len;
                   if (to_write > snd_buf_space) {
                       to_write = snd_buf_space;
                   }
                   if (to_write > 0) {
                       err_t err = tcp_write(cb->pcb, cb->from_real_buf, (u16_t)to_write, TCP_WRITE_FLAG_COPY);
                       if (err == ERR_OK) {
                           LOGD("lwIP layer: tcp_write queued %d bytes successfully", to_write);
                           tcp_output(cb->pcb);
                           memmove(cb->from_real_buf, cb->from_real_buf + to_write, cb->from_real_len - to_write);
                           cb->from_real_len -= to_write;
                       } else {
                           LOGD("lwIP layer: tcp_write failed with error code %d", err);
                       }
                   }
               }
            }
        }

        sys_check_timeouts();
        pthread_mutex_unlock(&lwip_mutex);
    } else {
        pthread_mutex_lock(&lwip_mutex);
        sys_check_timeouts();
        pthread_mutex_unlock(&lwip_mutex);
    }
}

JNIEXPORT void JNICALL
Java_io_github_gohoski_wolfius_LwipBridge_nativeStopLwIP(JNIEnv *env, jclass clazz) {
    pthread_mutex_lock(&lwip_mutex);
    is_running = 0;
    for (int i = 0; i < MAX_CONNS; i++) {
        close_bridge(&conns[i], "LwIP stopped");
    }
    tun_fd = -1;

    pthread_mutex_unlock(&lwip_mutex);
}