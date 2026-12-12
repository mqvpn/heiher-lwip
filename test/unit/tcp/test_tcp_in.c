#include "test_tcp_in.h"

#include "lwip/priv/tcp_priv.h"
#include "lwip/stats.h"
#include "tcp_helper.h"

#if !LWIP_STATS || !TCP_STATS || !MEMP_STATS
#error "This tests needs TCP- and MEMP-statistics enabled"
#endif
#if !TCP_QUEUE_OOSEQ
#error "This tests needs TCP_QUEUE_OOSEQ enabled"
#endif

/* Regression tests for the fixes to src/core/tcp_in.c. The first three
 * fixes are upstream lwIP's; their tests and the helpers are copied
 * unchanged from upstream's test/unit/tcp/test_tcp.c or test_tcp_oos.c:
 * - test_tcp_syn_rcvd_ack_seq_window: 6a3a9442 (bug #68927)
 * - test_tcp_recv_ooseq_straddle_rxwin: 3b94c1ab (CVE-2026-147166)
 * - test_tcp_recv_ooseq_fin_at_rxwin_edge: 777e6d40 (bug #68416)
 * test_tcp_recv_ooseq_fin_takeover_at_rxwin_edge is this fork's, for the FIN
 * that tcp_oos_insert_segment() hands to a segment ending at the window edge.
 */

/** CHECK_SEGMENTS_ON_OOSEQ:
 * 1: check count, seqno and len of segments on pcb->ooseq (strict)
 * 0: only check that bytes are received in correct order (less strict) */
#define CHECK_SEGMENTS_ON_OOSEQ 1

#if CHECK_SEGMENTS_ON_OOSEQ
#define EXPECT_OOSEQ(x) EXPECT(x)
#else
#define EXPECT_OOSEQ(x)
#endif

/* helper functions */

/** Get the numbers of segments on the ooseq list */
static int tcp_oos_count(struct tcp_pcb* pcb)
{
  int num = 0;
  struct tcp_seg* seg = pcb->ooseq;
  while(seg != NULL) {
    num++;
    seg = seg->next;
  }
  return num;
}

/** Get the seqno of a segment (by index) on the ooseq list
 *
 * @param pcb the pcb to check for ooseq segments
 * @param seg_index index of the segment on the ooseq list
 * @return seqno of the segment
 */
static u32_t
tcp_oos_seg_seqno(struct tcp_pcb* pcb, int seg_index)
{
  int num = 0;
  struct tcp_seg* seg = pcb->ooseq;

  /* then check the actual segment */
  while(seg != NULL) {
    if(num == seg_index) {
      return seg->tcphdr->seqno;
    }
    num++;
    seg = seg->next;
  }
  fail();
  return 0;
}

/** Get the tcplen (datalen + SYN/FIN) of a segment (by index) on the ooseq list
 *
 * @param pcb the pcb to check for ooseq segments
 * @param seg_index index of the segment on the ooseq list
 * @return tcplen of the segment
 */
static int
tcp_oos_seg_tcplen(struct tcp_pcb* pcb, int seg_index)
{
  int num = 0;
  struct tcp_seg* seg = pcb->ooseq;

  /* then check the actual segment */
  while(seg != NULL) {
    if(num == seg_index) {
      return TCP_TCPLEN(seg);
    }
    num++;
    seg = seg->next;
  }
  fail();
  return -1;
}

/* Setup/teardown functions */
static struct netif *old_netif_list;
static struct netif *old_netif_default;

static void
tcp_oos_setup(void)
{
  old_netif_list = netif_list;
  old_netif_default = netif_default;
  netif_list = NULL;
  netif_default = NULL;
  tcp_remove_all();
  lwip_check_ensure_no_alloc(SKIP_POOL(MEMP_SYS_TIMEOUT));
}

static void
tcp_oos_teardown(void)
{
  netif_list = NULL;
  netif_default = NULL;
  tcp_remove_all();
  /* restore netif_list for next tests (e.g. loopif) */
  netif_list = old_netif_list;
  netif_default = old_netif_default;
  lwip_check_ensure_no_alloc(SKIP_POOL(MEMP_SYS_TIMEOUT));
}

/* Test functions */

static char data_full_wnd[TCP_WND + TCP_MSS];

/* Count successful passive opens. */
static err_t
test_tcp_accept_count(void* arg, struct tcp_pcb* newpcb, err_t err)
{
  if ((err == ERR_OK) && (newpcb != NULL)) {
    (*(u8_t*)arg)++;
  }
  return ERR_OK;
}

/** Verify that SYN_RCVD does not complete the handshake for ACKs whose
 * sequence number is outside the receive window.
 */
START_TEST(test_tcp_syn_rcvd_ack_seq_window)
{
  struct netif netif;
  struct test_tcp_txcounters txcounters;
  struct tcp_pcb* pcb, * listen_pcb;
  struct tcp_pcb_listen* lpcb;
  struct pbuf* p;
  ip_addr_t src_addr;
  u8_t accept_count = 0;
  u16_t remote_port = 12345;
  u32_t ack_seq;
  int i;
  /* One below the left edge, the left edge, the last byte in the window,
   * the excluded right edge, and one beyond the right edge. */
  static const u8_t out_of_window[] = { 1, 0, 0, 1, 1 };

  LWIP_UNUSED_ARG(_i);
  test_tcp_init_netif(&netif, &txcounters, &test_local_ip, &test_netmask);
  ip_addr_copy(src_addr, test_remote_ip);

  listen_pcb = tcp_new();
  EXPECT_RET(listen_pcb != NULL);
  EXPECT(tcp_bind(listen_pcb, &netif.ip_addr, 1234) == ERR_OK);
  listen_pcb = tcp_listen(listen_pcb);
  EXPECT_RET(listen_pcb != NULL);
  lpcb = (struct tcp_pcb_listen*)listen_pcb;
  tcp_arg(listen_pcb, &accept_count);
  tcp_accept(listen_pcb, test_tcp_accept_count);

  for (i = 0; i < 5; i++, remote_port++) {
    /* Start a fresh passive open for each sequence position. */
    p = tcp_create_segment(&src_addr, &lpcb->local_ip, remote_port,
      lpcb->local_port, NULL, 0, 100000, 0, TCP_SYN);
    EXPECT_RET(p != NULL);
    test_tcp_input(p, &netif);

    /* Find the half-open child created by the SYN. */
    for (pcb = tcp_active_pcbs; pcb != NULL; pcb = pcb->next) {
      if (pcb->remote_port == remote_port) {
        break;
      }
    }
    EXPECT_RET(pcb != NULL);
    EXPECT(pcb->state == SYN_RCVD);

    switch (i) {
    case 0: ack_seq = pcb->rcv_nxt - 1; break;
    case 1: ack_seq = pcb->rcv_nxt; break;
    case 2: ack_seq = pcb->rcv_nxt + pcb->rcv_wnd - 1; break;
    case 3: ack_seq = pcb->rcv_nxt + pcb->rcv_wnd; break;
    default: ack_seq = pcb->rcv_nxt + pcb->rcv_wnd + 1; break;
    }

    /* Discard the SYN-ACK transmit count. An unacceptable ACK must cause
     * one response ACK; an acceptable ACK needs no reply. */
    txcounters.num_tx_calls = 0;
    p = tcp_create_segment(&src_addr, &lpcb->local_ip, remote_port,
      lpcb->local_port, NULL, 0, ack_seq,
      pcb->snd_nxt, TCP_ACK);
    EXPECT_RET(p != NULL);
    test_tcp_input(p, &netif);

    if (out_of_window[i]) {
      EXPECT(pcb->state == SYN_RCVD);
      EXPECT(accept_count == (u8_t)i);
      EXPECT(txcounters.num_tx_calls == 1);

      /* The rejected ACK must not consume the half-open PCB. A subsequent
       * in-window ACK should complete this same connection. */
      txcounters.num_tx_calls = 0;
      p = tcp_create_segment(&src_addr, &lpcb->local_ip, remote_port,
        lpcb->local_port, NULL, 0, pcb->rcv_nxt,
        pcb->snd_nxt, TCP_ACK);
      EXPECT_RET(p != NULL);
      test_tcp_input(p, &netif);
    }

    EXPECT(pcb->state == ESTABLISHED);
    EXPECT(accept_count == (u8_t)(i + 1));
    tcp_abort(pcb);
  }

  /* Half-open control: without the third ACK, the callback must not run. */
  p = tcp_create_segment(&src_addr, &lpcb->local_ip, remote_port,
    lpcb->local_port, NULL, 0, 100000, 0, TCP_SYN);
  EXPECT_RET(p != NULL);
  test_tcp_input(p, &netif);
  for (pcb = tcp_active_pcbs; pcb != NULL; pcb = pcb->next) {
    if (pcb->remote_port == remote_port) {
      break;
    }
  }
  EXPECT_RET(pcb != NULL);
  EXPECT(pcb->state == SYN_RCVD);
  EXPECT(accept_count == 5);
  tcp_abort(pcb);

  tcp_close(listen_pcb);
}
END_TEST

START_TEST(test_tcp_recv_ooseq_straddle_rxwin)
{
#if !TCP_OOSEQ_MAX_BYTES && !TCP_OOSEQ_MAX_PBUFS
  struct test_tcp_counters counters;
  struct tcp_pcb* pcb;
  struct pbuf *p_straddle, *pinseq;
  struct netif netif;
  u16_t straddle_off, straddle_len, fill_len;
  u32_t seg_end, win_edge;
  int i;

  for(i = 0; i < (int)sizeof(data_full_wnd); i++) {
    data_full_wnd[i] = (char)i;
  }

  test_tcp_init_netif(&netif, NULL, &test_local_ip, &test_netmask);
  memset(&counters, 0, sizeof(counters));
  counters.expected_data_len = TCP_WND;
  counters.expected_data = data_full_wnd;

  pcb = test_tcp_new_counters_pcb(&counters);
  EXPECT_RET(pcb != NULL);
  tcp_set_state(pcb, ESTABLISHED, &test_local_ip, &test_remote_ip, TEST_LOCAL_PORT, TEST_REMOTE_PORT);
  pcb->rcv_nxt = 0x8000;

  /* Out-of-order segment that STARTS inside the receive window but ENDS past
     its right edge (starts 200 bytes before rcv_nxt+rcv_wnd, length 500, so
     it ends 300 bytes beyond the edge). lwIP queues the first ooseq segment
     with tcp_seg_copy() and never trims its tail to the window (the
     in-sequence path does trim). */
  straddle_off = (u16_t)(pcb->rcv_wnd - 200);
  straddle_len = 500;
  p_straddle = tcp_create_rx_segment(pcb, &data_full_wnd[straddle_off], straddle_len, straddle_off, 0, TCP_ACK);
  EXPECT_RET(p_straddle != NULL);
  test_tcp_input(p_straddle, &netif);
  EXPECT(tcp_oos_count(pcb) == 1);

  /* A correct stack trims the queued segment's tail to the window edge.
     Reported (not EXPECTed) so the test goes on to show the consequence. */
  seg_end = tcp_oos_seg_seqno(pcb, 0) + tcp_oos_seg_tcplen(pcb, 0);
  win_edge = pcb->rcv_nxt + pcb->rcv_wnd;
  if (!TCP_SEQ_LEQ(seg_end, win_edge)) {
    printf("straddle_rxwin: queued ooseq segment ends %"U32_F" bytes past the receive window edge\n",
           (u32_t)(seg_end - win_edge));
    fflush(stdout);
  }

  /* One large in-order segment fills the gap in a single tcp_receive() call.
     It is trimmed to meet the queued segment, advancing rcv_nxt so the queued
     (still oversized) segment is dequeued in sequence and underflows rcv_wnd,
     tripping LWIP_ASSERT("tcp_receive: ooseq tcplen > rcv_wnd"). */
  fill_len = (u16_t)(pcb->rcv_wnd - 100);
  pinseq = tcp_create_rx_segment(pcb, &data_full_wnd[0], fill_len, 0, 0, TCP_ACK);
  EXPECT_RET(pinseq != NULL);
  test_tcp_input(pinseq, &netif);

  /* Only reached when the stack is fixed: the whole window was received. */
  EXPECT(counters.err_calls == 0);
  EXPECT(pcb->ooseq == NULL);
  tcp_abort(pcb);
#endif /* !TCP_OOSEQ_MAX_BYTES && !TCP_OOSEQ_MAX_PBUFS */
  LWIP_UNUSED_ARG(_i);
}
END_TEST

/** An out-of-sequence FIN at the receive-window edge must not be merged
 * into an in-sequence segment that already fills the receive window. */
START_TEST(test_tcp_recv_ooseq_fin_at_rxwin_edge)
{
#if TCP_WND <= (0xFFFF - IP_HLEN - TCP_HLEN - 1)
  struct test_tcp_counters counters;
  struct tcp_pcb* pcb;
  struct pbuf *p_fin, *p_ovr;
  struct netif netif;
  u32_t initial_rcv_nxt;
  int i;

  for (i = 0; i < (int)(TCP_WND + 1); i++) {
    data_full_wnd[i] = (char)i;
  }

  test_tcp_init_netif(&netif, NULL, &test_local_ip, &test_netmask);
  memset(&counters, 0, sizeof(counters));
  counters.expected_data_len = TCP_WND - 1;
  counters.expected_data = data_full_wnd;

  pcb = test_tcp_new_counters_pcb(&counters);
  EXPECT_RET(pcb != NULL);
  tcp_set_state(pcb, ESTABLISHED, &test_local_ip, &test_remote_ip, TEST_LOCAL_PORT, TEST_REMOTE_PORT);
  pcb->rcv_wnd = TCP_WND;
  initial_rcv_nxt = pcb->rcv_nxt;

  /* Queue a FIN at the last sequence number currently inside the window. */
  p_fin = tcp_create_rx_segment(pcb, NULL, 0, TCP_WND - 1, 0, TCP_ACK | TCP_FIN);
  EXPECT_RET(p_fin != NULL);
  if (p_fin != NULL) {
    test_tcp_input(p_fin, &netif);
    EXPECT_OOSEQ(tcp_oos_count(pcb) == 1);
    EXPECT_OOSEQ(tcp_oos_seg_seqno(pcb, 0) == initial_rcv_nxt + TCP_WND - 1);
    EXPECT_OOSEQ(tcp_oos_seg_tcplen(pcb, 0) == 1);
  }

  /* This in-sequence segment exceeds the window. Trimming it to the queued
   * FIN's sequence number must leave the FIN available for normal dequeue. */
  p_ovr = tcp_create_rx_segment(pcb, data_full_wnd, TCP_WND + 1, 0, 0, TCP_ACK);
  EXPECT_RET(p_ovr != NULL);
  if (p_ovr != NULL) {
    test_tcp_input(p_ovr, &netif);
    EXPECT(pcb->ooseq == NULL);
    EXPECT(pcb->rcv_nxt == initial_rcv_nxt + TCP_WND);
    EXPECT(pcb->rcv_wnd == 1);
    EXPECT(counters.recv_calls == 1);
    EXPECT(counters.recved_bytes == TCP_WND - 1);
    EXPECT(counters.close_calls == 1);
    EXPECT(counters.err_calls == 0);
  }

  EXPECT(MEMP_STATS_GET(used, MEMP_TCP_PCB) == 1);
  tcp_abort(pcb);
  EXPECT(MEMP_STATS_GET(used, MEMP_TCP_PCB) == 0);
#endif /* TCP_WND <= (0xFFFF - IP_HLEN - TCP_HLEN - 1) */
  LWIP_UNUSED_ARG(_i);
}
END_TEST

/** An out-of-sequence segment that reaches the right edge of the receive
 * window must not take over a queued FIN: the FIN would then be one sequence
 * number past the window. */
START_TEST(test_tcp_recv_ooseq_fin_takeover_at_rxwin_edge)
{
#if !TCP_OOSEQ_MAX_BYTES && !TCP_OOSEQ_MAX_PBUFS
  struct test_tcp_counters counters;
  struct tcp_pcb* pcb;
  struct tcp_seg* last;
  struct pbuf *p_fin, *p_edge, *p_fill;
  struct netif netif;
  u32_t initial_rcv_nxt;
  int i;

  for (i = 0; i < (int)sizeof(data_full_wnd); i++) {
    data_full_wnd[i] = (char)i;
  }

  test_tcp_init_netif(&netif, NULL, &test_local_ip, &test_netmask);
  memset(&counters, 0, sizeof(counters));
  counters.expected_data_len = TCP_WND - 1;
  counters.expected_data = data_full_wnd;

  pcb = test_tcp_new_counters_pcb(&counters);
  EXPECT_RET(pcb != NULL);
  tcp_set_state(pcb, ESTABLISHED, &test_local_ip, &test_remote_ip, TEST_LOCAL_PORT, TEST_REMOTE_PORT);
  pcb->rcv_wnd = TCP_WND;
  initial_rcv_nxt = pcb->rcv_nxt;

  /* Queue a FIN at the last sequence number inside the window. */
  p_fin = tcp_create_rx_segment(pcb, NULL, 0, TCP_WND - 1, 0, TCP_ACK | TCP_FIN);
  EXPECT_RET(p_fin != NULL);
  test_tcp_input(p_fin, &netif);
  EXPECT_OOSEQ(tcp_oos_count(pcb) == 1);

  /* 500 bytes from 200 bytes before the window edge: trimmed to the window,
     the segment covers the queued FIN. */
  p_edge = tcp_create_rx_segment(pcb, &data_full_wnd[TCP_WND - 200], 500, TCP_WND - 200, 0, TCP_ACK);
  EXPECT_RET(p_edge != NULL);
  test_tcp_input(p_edge, &netif);
  EXPECT_RET(pcb->ooseq != NULL);
  last = pcb->ooseq;
  while (last->next != NULL) {
    last = last->next;
  }
  EXPECT(TCP_SEQ_LEQ(last->tcphdr->seqno + TCP_TCPLEN(last), pcb->rcv_nxt + pcb->rcv_wnd));

  /* In-sequence data up to the queued segment: everything queued is then
     taken in order, within the window. */
  p_fill = tcp_create_rx_segment(pcb, data_full_wnd, TCP_WND - 200, 0, 0, TCP_ACK);
  EXPECT_RET(p_fill != NULL);
  test_tcp_input(p_fill, &netif);
  EXPECT(pcb->ooseq == NULL);
  EXPECT(pcb->rcv_nxt == initial_rcv_nxt + TCP_WND);
  EXPECT(pcb->rcv_wnd == 1);
  EXPECT(counters.recved_bytes == TCP_WND - 1);
  EXPECT(counters.close_calls == 1);
  EXPECT(counters.err_calls == 0);

  EXPECT(MEMP_STATS_GET(used, MEMP_TCP_PCB) == 1);
  tcp_abort(pcb);
  EXPECT(MEMP_STATS_GET(used, MEMP_TCP_PCB) == 0);
#endif /* !TCP_OOSEQ_MAX_BYTES && !TCP_OOSEQ_MAX_PBUFS */
  LWIP_UNUSED_ARG(_i);
}
END_TEST

/** Create the suite including all tests for this module */
Suite *
tcp_in_suite(void)
{
  testfunc tests[] = {
    TESTFUNC(test_tcp_syn_rcvd_ack_seq_window),
    TESTFUNC(test_tcp_recv_ooseq_straddle_rxwin),
    TESTFUNC(test_tcp_recv_ooseq_fin_at_rxwin_edge),
    TESTFUNC(test_tcp_recv_ooseq_fin_takeover_at_rxwin_edge)
  };
  return create_suite("TCP_IN", tests, sizeof(tests)/sizeof(testfunc), tcp_oos_setup, tcp_oos_teardown);
}
