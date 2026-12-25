/*
 * connect_scan.c — referencyjny TCP connect scan w C.
 *
 * Cel: dać punkt odniesienia do porównania z pynmap/engine.py
 * i pynmap/scan_connect.py. Te same stałe, ta sama tabela errno -> stan
 * portu, ten sam estymator RTT (Jacobson/Karels), to samo okno zatłoczenia
 * i te same zasady retransmisji.
 *
 * Skanuje jeden host, więc nie ma okna grupy. Pominięte są też dwa dodatki
 * z wersji w Pythonie: pingi czasowe i samoczynne wydłużanie przerw między
 * sondami.
 *
 * To NIE jest kod nmapa — jest napisany od zera na potrzeby porównania.
 * Oryginał (scan_engine_connect.cc) jest znacznie bardziej rozbudowany:
 * obsługuje wiele hostów, ping probes, IPv6, Windows, rate limiting
 * i integrację z NSE.
 *
 * Kompilacja:  make
 * Użycie:      ./connect_scan 127.0.0.1 1-1024
 *              ./connect_scan scanme.example.org 22,80,443 --reason
 */

#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Stałe — te same co w nmap.h i pynmap/constants.py                   */
/* ------------------------------------------------------------------ */

#define MIN_RTT_TIMEOUT_US      100000L     /* 100 ms  */
#define MAX_RTT_TIMEOUT_US    10000000L     /* 10 s    */
#define INITIAL_RTT_TIMEOUT_US 1000000L     /* 1 s     */
#define MIN_RTT_SLACK_US         10000L     /* 10 ms   */
#define MAX_RETRANSMISSIONS         10     /* sufit, nie cel: patrz tryno_limit() */
#define RATE_LIMIT_WAIT_US     1000000L     /* pauza przed pierwszą retransmisją */
#define MAX_WAIT_US            1000000L     /* najdłuższy pojedynczy sen pętli   */
#define MAX_BURST                   50     /* sondy między kolejnymi select()   */

#define LOW_CWND                     1
#define MAX_CWND                   300
#define INITIAL_CWND                10
#define INITIAL_SSTHRESH            75
#define SLOW_INCR                    1
#define CA_INCR                      1
#define CC_SCALE_MAX                50
#define DROP_SSTHRESH_DIVISOR      1.5

#define MAX_PORTS                65535

/* ------------------------------------------------------------------ */
/* Stany portów i powody                                               */
/* ------------------------------------------------------------------ */

typedef enum {
    PORT_UNKNOWN = 0,
    PORT_OPEN,
    PORT_CLOSED,
    PORT_FILTERED
} port_state_t;

typedef enum {
    ER_UNKNOWN = 0,
    ER_CONACCEPT,          /* connect() się udał — nmap drukuje "syn-ack" */
    ER_CONREFUSED,
    ER_ADMINPROHIBITED,
    ER_HOSTUNREACH,
    ER_NETUNREACH,
    ER_PROTOUNREACH,
    ER_DESTUNREACH,
    ER_NORESPONSE
} reason_t;

static const char *state_str(port_state_t s)
{
    switch (s) {
    case PORT_OPEN:     return "open";
    case PORT_CLOSED:   return "closed";
    case PORT_FILTERED: return "filtered";
    default:            return "unknown";
    }
}

static const char *reason_str(reason_t r)
{
    switch (r) {
    case ER_CONACCEPT:       return "syn-ack";
    case ER_CONREFUSED:      return "conn-refused";
    case ER_ADMINPROHIBITED: return "admin-prohibited";
    case ER_HOSTUNREACH:     return "host-unreach";
    case ER_NETUNREACH:      return "net-unreach";
    case ER_PROTOUNREACH:    return "proto-unreach";
    case ER_DESTUNREACH:     return "dest-unreach";
    case ER_NORESPONSE:      return "no-response";
    default:                 return "unknown";
    }
}

/*
 * Tabela errno -> (stan, powód), ta sama co w scan_connect.py i w
 * docs/port-states.md. W Pythonie to jeden słownik; tutaj musi być
 * funkcja ze switchem, bo C nie ma literałów map.
 */
static void classify_errno(int code, port_state_t *state, reason_t *reason)
{
    switch (code) {
    case 0:
    case EISCONN:
    case ECONNRESET:             /* połączenie powstało i zostało zerwane, */
    case EPIPE:                  /* więc ktoś je przyjął                   */
        *state = PORT_OPEN;      *reason = ER_CONACCEPT;       break;
    case ECONNREFUSED:
        *state = PORT_CLOSED;    *reason = ER_CONREFUSED;      break;
    case EACCES:
    case EPERM:
        *state = PORT_FILTERED;  *reason = ER_ADMINPROHIBITED; break;
    case ENOPROTOOPT:
        *state = PORT_FILTERED;  *reason = ER_PROTOUNREACH;    break;
    case EHOSTUNREACH:
        *state = PORT_FILTERED;  *reason = ER_HOSTUNREACH;     break;
    case ENETUNREACH:
        *state = PORT_FILTERED;  *reason = ER_NETUNREACH;      break;
#ifdef ENONET
    case ENONET:
        *state = PORT_FILTERED;  *reason = ER_DESTUNREACH;     break;
#endif
    case ETIMEDOUT:
    case EHOSTDOWN:
        *state = PORT_FILTERED;  *reason = ER_NORESPONSE;      break;
    default:
        *state = PORT_UNKNOWN;   *reason = ER_UNKNOWN;         break;
    }
}

/* ------------------------------------------------------------------ */
/* Estymator RTT — odpowiednik adjust_timeouts2()                      */
/* ------------------------------------------------------------------ */

struct timeout_info {
    long srtt;      /* wygładzony RTT [µs], -1 = brak próbki */
    long rttvar;    /* wariancja [µs]                        */
    long timeout;   /* aktualny próg [µs]                    */
};

static void timeout_init(struct timeout_info *to)
{
    to->srtt = -1;
    to->rttvar = -1;
    to->timeout = INITIAL_RTT_TIMEOUT_US;
}

static long box_l(long low, long high, long value)
{
    if (value < low)  return low;
    if (value > high) return high;
    return value;
}

static void timeout_adjust(struct timeout_info *to, long delta)
{
    if (delta < 0 && delta > -50000)
        delta = 10000;              /* rozjazd zegarów */
    else if (delta < 0)
        return;

    if (to->srtt == -1 && to->rttvar == -1) {
        to->srtt = delta;
        to->rttvar = box_l(5000, 2000000, to->srtt);
        to->timeout = to->srtt + (to->rttvar << 2);
    } else {
        long rttdelta;

        if (delta >= 8000000)
            return;

        rttdelta = delta - to->srtt;
        if (rttdelta > 1500000 && rttdelta > 3 * to->srtt + 2 * to->rttvar)
            return;

        to->srtt   += rttdelta >> 3;
        to->rttvar += (labs(rttdelta) - to->rttvar) >> 2;
        to->timeout = to->srtt + (to->rttvar << 2);
    }

    if (to->rttvar > 2300000)
        to->rttvar = 2000000;

    to->timeout = box_l(MIN_RTT_TIMEOUT_US, MAX_RTT_TIMEOUT_US, to->timeout);
}

/*
 * Ile czekać na odpowiedź: co najmniej 10 ms ponad RTT. Na równym łączu
 * wariancja spada prawie do zera i bez zapasu byle drgnienie udaje stratę.
 */
static long probe_timeout(const struct timeout_info *to)
{
    long with_slack = to->srtt + MIN_RTT_SLACK_US;

    if (with_slack > MAX_RTT_TIMEOUT_US)
        with_slack = MAX_RTT_TIMEOUT_US;
    return to->timeout > with_slack ? to->timeout : with_slack;
}

/* ------------------------------------------------------------------ */
/* Okno zatłoczenia — odpowiednik ultra_timing_vals                    */
/* ------------------------------------------------------------------ */

struct timing_vals {
    double cwnd;
    int    ssthresh;
    long   replies_expected;
    long   replies_received;
    int64_t last_drop;      /* kiedy ostatnio zmniejszono okno [µs] */
};

static void timing_init(struct timing_vals *t)
{
    t->cwnd = INITIAL_CWND;
    t->ssthresh = INITIAL_SSTHRESH;
    t->replies_expected = 0;
    t->replies_received = 0;
    t->last_drop = INT64_MIN;
}

static double cc_scale(const struct timing_vals *t)
{
    double ratio;

    if (t->replies_received <= 0)
        return 1.0;

    ratio = (double)t->replies_expected / (double)t->replies_received;
    return ratio < CC_SCALE_MAX ? ratio : CC_SCALE_MAX;
}

static void timing_ack(struct timing_vals *t)
{
    double scale;

    t->replies_received++;
    scale = cc_scale(t);

    if (t->cwnd < t->ssthresh) {
        t->cwnd += SLOW_INCR * scale;
        if (t->cwnd > t->ssthresh)
            t->cwnd = t->ssthresh;
    } else {
        t->cwnd += CA_INCR / t->cwnd * scale;
    }

    if (t->cwnd > MAX_CWND)
        t->cwnd = MAX_CWND;
}

/*
 * Reakcja na wykrytą stratę pakietu. Straty przychodzą falami: sonda wysłana
 * przed ostatnim zmniejszeniem okna mówi o zatorze, na który już
 * zareagowaliśmy.
 */
static void timing_drop(struct timing_vals *t, int in_flight,
                        int64_t now, int64_t sent_at)
{
    int new_ssthresh;

    if (sent_at <= t->last_drop)
        return;

    t->cwnd = LOW_CWND;
    new_ssthresh = (int)(in_flight / DROP_SSTHRESH_DIVISOR);
    t->ssthresh = new_ssthresh > 2 ? new_ssthresh : 2;
    t->last_drop = now;
}

/* ------------------------------------------------------------------ */
/* Sonda i wynik                                                       */
/* ------------------------------------------------------------------ */

struct probe {
    int     fd;             /* -1 = wolne miejsce w tablicy */
    int     port;
    int     tryno;
    int64_t sent_at;
};

struct port_result {
    int          port;
    port_state_t state;
    reason_t     reason;
    long         rtt_us;
};

/* Port, którego ostatnia sonda nie doczekała się odpowiedzi */
struct retry {
    int port;
    int tryno;
};

/*
 * Stos portów do ponowienia. Najpierw idą te, które zamilkły ostatnio, jak
 * w nmapie: gdy cel limituje odpowiedzi, lepiej drążyć kilka portów, niż każdemu
 * po kolei zmarnować próbę. Miejsca wystarcza, bo port jest na nim najwyżej raz.
 */
struct retry_stack {
    struct retry *items;
    int           count;
};

static void push_retry(struct retry_stack *stack, struct retry item)
{
    stack->items[stack->count++] = item;
}

/* ------------------------------------------------------------------ */
/* Zegar                                                               */
/* ------------------------------------------------------------------ */

/*
 * Mikrosekundy z zegara monotonicznego. gettimeofday() cofa się i skacze,
 * gdy NTP albo administrator poprawi czas, a wtedy sondy wygasają od razu
 * albo wcale.
 */
static int64_t now_us(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* ------------------------------------------------------------------ */
/* Parsowanie portów — odpowiednik getpts()                            */
/* ------------------------------------------------------------------ */

/* Mapa bitowa "port juz dodany" — 8 KB, wiec spokojnie na stosie.
 * Wersja w Pythonie trzyma porty w set(), wiec '22,22,80' daje tam DWA porty.
 * Tutaj kazde wystapienie dopisywalo osobny wpis, a record_result()
 * aktualizuje tylko PIERWSZY wpis o danym numerze i wraca — duplikaty
 * zostawaly ze stanem domyslnym (filtered/no-response). Raport pokazywal
 * wiec ten sam port dwa razy, w dwoch sprzecznych stanach, a podsumowanie
 * liczylo porty, ktorych nie ma. */
#define SEEN_BYTES ((MAX_PORTS + 8) / 8)

static bool seen_add(unsigned char *seen, int port)
{
    const int idx = port >> 3;
    const unsigned char bit = (unsigned char)(1u << (port & 7));

    if (seen[idx] & bit)
        return false;
    seen[idx] |= bit;
    return true;
}

/* Ile razy pod rzad tolerujemy porazke socket() przy zerowej liczbie sond
 * w locie, zanim uznamy skan za niewykonalny. Tyle samo co w wersji
 * w Pythonie (_FD_FAILURE_LIMIT w pynmap/scan_connect.py). */
#define FD_FAILURE_LIMIT 3

static int parse_ports(const char *spec, int *ports, int max_ports)
{
    char *copy, *token, *saveptr;
    int count = 0;
    unsigned char seen[SEEN_BYTES];

    memset(seen, 0, sizeof(seen));

    copy = strdup(spec);
    if (copy == NULL) {
        perror("strdup");
        return -1;
    }

    if (strcmp(spec, "-") == 0) {
        free(copy);
        for (int p = 1; p <= MAX_PORTS && count < max_ports; p++)
            ports[count++] = p;
        return count;
    }

    token = strtok_r(copy, ",", &saveptr);
    while (token != NULL) {
        char *dash = strchr(token, '-');

        if (dash != NULL) {
            int lo, hi;

            *dash = '\0';
            lo = (*token == '\0') ? 1 : atoi(token);
            hi = (*(dash + 1) == '\0') ? MAX_PORTS : atoi(dash + 1);

            if (lo < 1 || hi > MAX_PORTS || lo > hi) {
                fprintf(stderr, "Niepoprawny zakres portów: %s-%s\n",
                        token, dash + 1);
                free(copy);
                return -1;
            }
            for (int p = lo; p <= hi && count < max_ports; p++)
                if (seen_add(seen, p))
                    ports[count++] = p;
        } else {
            int p = atoi(token);

            if (p < 1 || p > MAX_PORTS) {
                fprintf(stderr, "Port poza zakresem 1-65535: %s\n", token);
                free(copy);
                return -1;
            }
            if (count < max_ports && seen_add(seen, p))
                ports[count++] = p;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }

    free(copy);
    return count;
}

/* Komparator do qsort() przy wypisywaniu raportu rosnąco po porcie */
static int compare_results_by_port(const void *a, const void *b)
{
    const struct port_result *ra = a;
    const struct port_result *rb = b;

    if (ra->port < rb->port) return -1;
    if (ra->port > rb->port) return 1;
    return 0;
}

/* Tasowanie Fishera-Yatesa — odpowiednik losowania kolejności portów */
static void shuffle_ports(int *ports, int count)
{
    for (int i = count - 1; i > 0; i--) {
        int j = rand() % (i + 1);
        int tmp = ports[i];
        ports[i] = ports[j];
        ports[j] = tmp;
    }
}

/*
 * Przesuwa popularne porty na początek (po tasowaniu, więc między sobą są
 * nadal w losowej kolejności). Do pierwszej odpowiedzi nie znamy RTT i każda
 * dziesiątka cichych portów kosztuje pełne timeouty. Lista ta sama co
 * POPULAR_TCP_PORTS w pynmap/services.py.
 */
static void popular_ports_first(int *ports, int count)
{
    static const int popular[] = {
        80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306,
        8080, 23, 993, 995, 5432, 1723, 111, 5900, 587, 8443, 8888, 1433
    };
    int front = 0;

    for (int i = 0; i < count; i++) {
        for (size_t k = 0; k < sizeof(popular) / sizeof(popular[0]); k++) {
            if (ports[i] == popular[k]) {
                int tmp = ports[front];

                ports[front++] = ports[i];
                ports[i] = tmp;
                break;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Limit deskryptorów                                                  */
/* ------------------------------------------------------------------ */

static int max_sockets_allowed(void)
{
    struct rlimit rl;

    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur == RLIM_INFINITY)
        return FD_SETSIZE - 32;
    if (rl.rlim_cur < 40)
        return 8;

    /* fd_set mieści tylko deskryptory mniejsze od FD_SETSIZE; FD_SET()
     * na większym pisze poza tablicę */
    return rl.rlim_cur - 32 > FD_SETSIZE - 32 ? FD_SETSIZE - 32
                                              : (int)(rl.rlim_cur - 32);
}

/* ------------------------------------------------------------------ */
/* Główna pętla skanowania                                             */
/* ------------------------------------------------------------------ */

struct scanner {
    struct sockaddr_storage target;
    socklen_t               target_len;
    int                     family;

    int                *ports;          /* kolejność wysyłania (potasowana) */
    int                 port_count;
    int                 next_port_idx;

    struct port_result *results;
    int                *result_index;   /* numer portu -> indeks w results */

    struct probe       *probes;
    int                 probe_capacity;
    int                 in_flight;

    struct retry_stack  waiting;        /* przysługuje im kolejna próba */
    struct retry_stack  bench;          /* próby wyczerpane, chyba że limit wzrośnie */
    int                 max_retries;
    int                 max_successful_tryno;
    int                 max_tryno_sent;
    int64_t             hold_until;     /* pauza przed retransmisją */

    int                 burst;          /* sondy od ostatniego select() */
    int                 fd_failures;    /* porażki socket() pod rząd, bez sond w locie */
    bool                aborted;

    struct timeout_info to;
    struct timing_vals  timing;

    long                probes_sent;
    long                replies;
};

/*
 * Najwyższy dozwolony numer próby — odpowiednik allowedTryno() z nmapa.
 *
 * Cichy port dostaje jedną retransmisję. Każda odpowiedź na wyższą próbę
 * dowodzi, że pakiety giną, i podnosi limit o jeden, aż do max_retries.
 */
static int tryno_limit(const struct scanner *sc)
{
    int limit = sc->max_successful_tryno + 1;

    return limit < sc->max_retries ? limit : sc->max_retries;
}

static void set_target_port(struct scanner *sc, int port)
{
    if (sc->family == AF_INET6)
        ((struct sockaddr_in6 *)&sc->target)->sin6_port = htons((uint16_t)port);
    else
        ((struct sockaddr_in *)&sc->target)->sin_port = htons((uint16_t)port);
}

static struct probe *free_probe_slot(struct scanner *sc)
{
    for (int i = 0; i < sc->probe_capacity; i++)
        if (sc->probes[i].fd < 0)
            return &sc->probes[i];
    return NULL;
}

static void close_probe(struct scanner *sc, struct probe *p)
{
    close(p->fd);
    p->fd = -1;
    sc->in_flight--;
}

/*
 * Wynik nieblokującego connect(): errno, 0 dla połączenia albo -1, gdy
 * gniazdo nie mówi nic użytecznego. Odpowiednik read_connect_result().
 */
static int read_connect_result(int fd)
{
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);

    /* Drugi obrót: RST potrafi przyjść między odczytem SO_ERROR
     * a getpeername(), i wtedy błąd czeka w SO_ERROR dopiero teraz. */
    for (int attempt = 0; attempt < 2; attempt++) {
        int code = 0;
        socklen_t len = sizeof(code);

        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &code, &len) != 0)
            return errno;
        if (code != 0)
            return code;
        if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) == 0)
            return 0;
    }
    return -1;
}

/*
 * Czy gniazdo połączyło się samo ze sobą: przy skanowaniu localhosta jądro
 * może wybrać na port źródłowy właśnie ten port, który badamy.
 */
static bool is_self_connected(int fd)
{
    struct sockaddr_storage local, peer;
    socklen_t local_len = sizeof(local), peer_len = sizeof(peer);

    memset(&local, 0, sizeof(local));
    memset(&peer, 0, sizeof(peer));
    return getsockname(fd, (struct sockaddr *)&local, &local_len) == 0 &&
           getpeername(fd, (struct sockaddr *)&peer, &peer_len) == 0 &&
           local_len == peer_len && memcmp(&local, &peer, local_len) == 0;
}

/* Sonda bez odpowiedzi. Okna nie ruszamy: cisza to zwykle firewall. */
static void handle_silence(struct scanner *sc, struct probe *p)
{
    struct retry item = { p->port, p->tryno };

    sc->timing.replies_expected++;
    push_retry(p->tryno < tryno_limit(sc) ? &sc->waiting : &sc->bench, item);
    close_probe(sc, p);
}

/* Odpowiedziała dopiero dalsza próba, więc ciche porty dostają kolejną szansę */
static void raise_tryno_limit(struct scanner *sc, int tryno)
{
    int benched = sc->bench.count;

    sc->max_successful_tryno = tryno;
    sc->bench.count = 0;
    for (int i = 0; i < benched; i++) {
        struct retry item = sc->bench.items[i];

        push_retry(item.tryno < tryno_limit(sc) ? &sc->waiting : &sc->bench, item);
    }
}

/* Odpowiednik ConnectScanner._handle_result() i HostScanStats.register_reply() */
static void handle_result(struct scanner *sc, struct probe *p, int code, int64_t now)
{
    port_state_t state = PORT_UNKNOWN;
    reason_t reason = ER_UNKNOWN;
    struct port_result *result = &sc->results[sc->result_index[p->port]];
    bool retransmitted = p->tryno > 0;

    if (code >= 0 && !(code == 0 && is_self_connected(p->fd)))
        classify_errno(code, &state, &reason);
    if (state == PORT_UNKNOWN) {
        handle_silence(sc, p);
        return;
    }

    result->state  = state;
    result->reason = reason;
    result->rtt_us = (long)(now - p->sent_at);
    timeout_adjust(&sc->to, result->rtt_us);
    sc->replies++;

    /* Błędy ICMP są limitowane w jądrze celu, więc "filtered" dopiero na
     * ponowienie nie świadczy o stratach w sieci. */
    if (!(state == PORT_FILTERED && retransmitted)) {
        sc->timing.replies_expected++;
        if (retransmitted)
            timing_drop(&sc->timing, sc->in_flight, now, p->sent_at);
        timing_ack(&sc->timing);
        if (p->tryno > sc->max_successful_tryno)
            raise_tryno_limit(sc, p->tryno);
    }
    close_probe(sc, p);
}

/*
 * Wysyła jedną sondę: tworzy nieblokujący socket i woła connect().
 * Odpowiednik ConnectScanner._launch(). Zwraca false, gdy sonda nie wyszła;
 * port zostaje wtedy w kolejce, z której pochodził.
 */
static bool launch_probe(struct scanner *sc, int port, int tryno)
{
    struct probe *p = free_probe_slot(sc);
    struct linger lg = { 1, 0 };
    int fd, flags;

    if (p == NULL)
        return false;

    fd = socket(sc->family, SOCK_STREAM, 0);
    if (fd < 0) {
        /* Gdy coś leci, zwolni deskryptor i warto poczekać. Gdy nie leci nic,
         * nie ma na co: bez tego licznika pętla kręciłaby się bez końca. */
        if ((errno == EMFILE || errno == ENFILE) &&
            (sc->in_flight > 0 || ++sc->fd_failures < FD_FAILURE_LIMIT))
            return false;
        fprintf(stderr, "connect_scan: socket(): %s%s\n", strerror(errno),
                errno == EMFILE || errno == ENFILE ? " (zwiększ ulimit -n)" : "");
        sc->aborted = true;
        return false;
    }
    sc->fd_failures = 0;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        perror("fcntl");
        close(fd);
        sc->aborted = true;
        return false;
    }

    /* RST zamiast FIN przy zamknięciu — jak init_socket() w nmapie */
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));

    set_target_port(sc, port);
    p->fd      = fd;
    p->port    = port;
    p->tryno   = tryno;
    p->sent_at = now_us();
    sc->in_flight++;
    sc->probes_sent++;

    if (connect(fd, (struct sockaddr *)&sc->target, sc->target_len) == 0)
        handle_result(sc, p, 0, now_us());          /* typowe dla localhost */
    else if (errno != EINPROGRESS && errno != EALREADY && errno != EAGAIN)
        handle_result(sc, p, errno, now_us());
    return true;
}

/*
 * Wysyła, dopóki pozwala okno zatłoczenia. Odpowiednik trzech faz z
 * UltraScan._run(), ale dla jednego hosta. Zwraca true, jeśli po select()
 * od razu jest co robić.
 */
static bool send_probes(struct scanner *sc)
{
    while (sc->timing.cwnd >= sc->in_flight + 0.5 && !sc->aborted) {
        if (sc->burst++ >= MAX_BURST)
            return true;                            /* czas posłuchać */

        if (now_us() < sc->hold_until)
            return false;

        if (sc->waiting.count > 0) {
            struct retry item = sc->waiting.items[sc->waiting.count - 1];

            /* Pierwsza sonda o nowym numerze próby czeka sekundę: cel, który
             * limituje odpowiedzi, odzyska w tym czasie prawo do kolejnej. */
            if (item.tryno + 1 > sc->max_tryno_sent && sc->port_count > 1) {
                sc->max_tryno_sent = item.tryno + 1;
                sc->hold_until = now_us() + RATE_LIMIT_WAIT_US;
                return false;
            }
            /* Zdejmujemy PRZED wysłaniem, bo sonda może od razu wrócić na stos */
            sc->waiting.count--;
            if (!launch_probe(sc, item.port, item.tryno + 1)) {
                sc->waiting.count++;
                return false;
            }
        } else if (sc->next_port_idx < sc->port_count) {
            if (!launch_probe(sc, sc->ports[sc->next_port_idx], 0))
                return false;
            sc->next_port_idx++;
        } else {
            return false;
        }
    }
    return false;
}

/* Odpowiednik UltraScan._next_event_at(): kiedy pętla będzie miała co robić */
static int64_t next_event_at(const struct scanner *sc, int64_t now)
{
    int64_t wake = now + MAX_WAIT_US;

    if (sc->hold_until > now && sc->hold_until < wake)
        wake = sc->hold_until;
    for (int i = 0; i < sc->probe_capacity; i++)
        if (sc->probes[i].fd >= 0 && sc->probes[i].sent_at + probe_timeout(&sc->to) < wake)
            wake = sc->probes[i].sent_at + probe_timeout(&sc->to);
    return wake > now ? wake : now;
}

/* Odpowiednik do_one_select_round() */
static void wait_for_replies(struct scanner *sc, bool more_to_send)
{
    fd_set wfds;
    struct timeval tv;
    int maxfd = -1;
    int64_t now = now_us();
    int64_t wait = more_to_send ? 0 : next_event_at(sc, now) - now;

    FD_ZERO(&wfds);
    for (int i = 0; i < sc->probe_capacity; i++) {
        if (sc->probes[i].fd < 0)
            continue;
        FD_SET(sc->probes[i].fd, &wfds);
        if (sc->probes[i].fd > maxfd)
            maxfd = sc->probes[i].fd;
    }

    tv.tv_sec  = wait / 1000000;
    tv.tv_usec = wait % 1000000;
    sc->burst = 0;
    if (select(maxfd + 1, NULL, &wfds, NULL, &tv) <= 0)
        return;

    now = now_us();
    for (int i = 0; i < sc->probe_capacity; i++) {
        struct probe *p = &sc->probes[i];

        if (p->fd >= 0 && FD_ISSET(p->fd, &wfds))
            handle_result(sc, p, read_connect_result(p->fd), now);
    }
}

/* Timeout liczymy z bieżącej estymaty RTT, a nie z tej z chwili wysłania */
static void expire_probes(struct scanner *sc)
{
    int64_t now = now_us();

    for (int i = 0; i < sc->probe_capacity; i++)
        if (sc->probes[i].fd >= 0 && sc->probes[i].sent_at + probe_timeout(&sc->to) <= now)
            handle_silence(sc, &sc->probes[i]);
}

/* Porty na ławce nie liczą się jako praca: zostaje im stan domyślny */
static bool work_left(const struct scanner *sc)
{
    return !sc->aborted && (sc->in_flight > 0 || sc->waiting.count > 0 ||
                            sc->next_port_idx < sc->port_count);
}

static void scanner_free(struct scanner *sc)
{
    for (int i = 0; sc->probes != NULL && i < sc->probe_capacity; i++)
        if (sc->probes[i].fd >= 0)
            close(sc->probes[i].fd);
    free(sc->probes);
    free(sc->waiting.items);
    free(sc->bench.items);
    free(sc->result_index);
    free(sc->results);
    free(sc->ports);
}

/* Porty są już wczytane. Zwraca false, gdy zabrakło pamięci. */
static bool scanner_init(struct scanner *sc)
{
    const size_t n = (size_t)sc->port_count;
    int max_sockets = max_sockets_allowed();

    sc->probe_capacity = max_sockets < sc->port_count ? max_sockets : sc->port_count;
    sc->probes = calloc((size_t)sc->probe_capacity, sizeof(*sc->probes));
    sc->waiting.items = calloc(n, sizeof(*sc->waiting.items));
    sc->bench.items = calloc(n, sizeof(*sc->bench.items));
    sc->results = calloc(n, sizeof(*sc->results));
    sc->result_index = calloc(MAX_PORTS + 1, sizeof(*sc->result_index));
    if (sc->probes == NULL || sc->waiting.items == NULL || sc->bench.items == NULL ||
        sc->results == NULL || sc->result_index == NULL)
        return false;

    for (int i = 0; i < sc->probe_capacity; i++)
        sc->probes[i].fd = -1;
    for (int i = 0; i < sc->port_count; i++) {
        sc->results[i].port   = sc->ports[i];
        sc->results[i].state  = PORT_FILTERED;      /* stan domyślny */
        sc->results[i].reason = ER_NORESPONSE;
        sc->results[i].rtt_us = -1;
        sc->result_index[sc->ports[i]] = i;
    }

    timeout_init(&sc->to);
    timing_init(&sc->timing);
    sc->max_retries = MAX_RETRANSMISSIONS;
    return true;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *prog)
{
    fprintf(stderr,
            "Użycie: %s <host> <porty> [--reason] [--open] [-r]\n"
            "  porty:    80 | 1-1024 | 22,80,443 | -\n"
            "  --reason: pokaż powód przypisania stanu\n"
            "  --open:   pokaż tylko porty otwarte\n"
            "  -r:       nie losuj kolejności portów\n",
            prog);
}

int main(int argc, char **argv)
{
    struct scanner sc;
    struct addrinfo hints, *res;
    int64_t start, end;
    bool show_reason = false, only_open = false, randomize = true;
    int rc;
    const char *host, *portspec;
    char addrbuf[INET6_ADDRSTRLEN] = "?";

    if (argc < 3) {
        usage(argv[0]);
        return 2;
    }

    host = argv[1];
    portspec = argv[2];

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--reason") == 0)      show_reason = true;
        else if (strcmp(argv[i], "--open") == 0)   only_open = true;
        else if (strcmp(argv[i], "-r") == 0)       randomize = false;
        else {
            fprintf(stderr, "Nieznana opcja: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        }
    }

    memset(&sc, 0, sizeof(sc));

    /* --- rozwiązanie nazwy -------------------------------------- */
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "Nie udało się rozwiązać '%s': %s\n",
                host, gai_strerror(rc));
        return 1;
    }

    memcpy(&sc.target, res->ai_addr, res->ai_addrlen);
    sc.target_len = res->ai_addrlen;
    sc.family = res->ai_family;

    if (sc.family == AF_INET6)
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&sc.target)->sin6_addr,
                  addrbuf, sizeof(addrbuf));
    else
        inet_ntop(AF_INET, &((struct sockaddr_in *)&sc.target)->sin_addr,
                  addrbuf, sizeof(addrbuf));

    freeaddrinfo(res);

    /* --- porty --------------------------------------------------- */
    sc.ports = calloc(MAX_PORTS, sizeof(int));
    if (sc.ports == NULL) {
        perror("calloc");
        return 1;
    }

    sc.port_count = parse_ports(portspec, sc.ports, MAX_PORTS);
    if (sc.port_count <= 0) {
        scanner_free(&sc);
        return 2;
    }
    if (!scanner_init(&sc)) {
        perror("calloc");
        scanner_free(&sc);
        return 1;
    }

    srand((unsigned)time(NULL));
    if (randomize) {
        shuffle_ports(sc.ports, sc.port_count);
        popular_ports_first(sc.ports, sc.port_count);
    }

    printf("Starting connect_scan (C reference) against %s [%d portów]\n",
           addrbuf, sc.port_count);

    start = now_us();

    /* --- pętla główna: ta sama kolejność faz co w UltraScan._run() */
    while (work_left(&sc)) {
        bool more_to_send = send_probes(&sc);

        wait_for_replies(&sc, more_to_send);
        expire_probes(&sc);
    }

    end = now_us();
    if (sc.bench.count > 0 && sc.max_successful_tryno + 1 > sc.max_retries)
        fprintf(stderr, "Uwaga: sieć gubi pakiety, a limit retransmisji (%d) "
                "się skończył\n", sc.max_retries);

    /* --- raport --------------------------------------------------- */
    {
        int open_count = 0, closed_count = 0, filtered_count = 0;
        char label[16];

        /*
         * Sortujemy wyniki po numerze portu i wypisujemy liniowo: O(n log n).
         * Pierwsza wersja robiła tu podwójną pętlę po 1..65535 i po tablicy
         * wyników, czyli O(65535 * n) — przy 1024 portach to 67 mln iteracji
         * i raport trwał dłużej niż sam skan.
         */
        qsort(sc.results, (size_t)sc.port_count,
              sizeof(struct port_result), compare_results_by_port);

        printf("\n%-10s%-12s%s\n", "PORT", "STATE",
               show_reason ? "REASON" : "");

        for (int i = 0; i < sc.port_count; i++) {
            switch (sc.results[i].state) {
            case PORT_OPEN:     open_count++;     break;
            case PORT_CLOSED:   closed_count++;   break;
            default:            filtered_count++; break;
            }

            if (only_open && sc.results[i].state != PORT_OPEN)
                continue;

            snprintf(label, sizeof(label), "%d/tcp", sc.results[i].port);
            printf("%-10s%-12s", label, state_str(sc.results[i].state));
            if (show_reason)
                printf("%s", reason_str(sc.results[i].reason));
            printf("\n");
        }

        printf("\nPodsumowanie: %d open, %d closed, %d filtered\n",
               open_count, closed_count, filtered_count);
        printf("Sondy wysłane: %ld, odpowiedzi: %ld\n", sc.probes_sent, sc.replies);
        printf("Czas: %.3f s (srtt=%ld µs, timeout=%ld µs, cwnd=%.1f)\n",
               (double)(end - start) / 1000000.0,
               sc.to.srtt, sc.to.timeout, sc.timing.cwnd);
    }

    scanner_free(&sc);          /* w Pythonie zrobiłby to GC */
    return 0;
}
