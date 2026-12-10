// Fuzzes the p2p out-of-band metadata client (p2p/util/epoll_client.cc) the
// way a remote server reaches it: the client connects and sends requests, and
// the input is the raw byte stream the server writes back (u32 big-endian
// length-framed responses), parsed by EpollClient::parse_responses and
// dispatched to the registered callbacks. Each callback decodes its response
// as a notification, like the endpoints' handlers do.
//
// State kept across inputs on purpose: one EpollClient (event-loop thread)
// and one loopback listening socket. Every input uses a fresh connection, and
// the harness waits until the client has torn that connection down (it does
// so on server EOF), so no per-connection state survives.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <thread>

#include "socket_helpers.h"
#include "util/epoll_client.h"

static std::unique_ptr<EpollClient> client;
static int listener = -1;
static int port = 0;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  std::cout.setstate(std::ios::failbit);
  listener = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = 0;
  inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
  socklen_t len = sizeof(a);
  if (bind(listener, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0 ||
      listen(listener, 16) < 0 ||
      getsockname(listener, reinterpret_cast<sockaddr*>(&a), &len) < 0)
    abort();
  port = ntohs(a.sin_port);
  client = std::make_unique<EpollClient>();
  if (!client->start()) abort();
  return 0;
}

static bool recv_all(int s, char* buf, size_t n) {
  size_t got = 0;
  while (got < n) {
    ssize_t r = recv(s, buf + got, n - got, 0);
    if (r <= 0) return false;
    got += r;
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(uint8_t const* data, size_t size) {
  std::string key = client->connect_to_server("127.0.0.1", port);
  if (key.empty()) abort();
  int s = accept(listener, nullptr, nullptr);
  if (s < 0) abort();

  static constexpr int kRequests = 4;
  std::string const request = "meta-request";
  for (int i = 0; i < kRequests; ++i) {
    client->send_meta(key, request, [](std::string const& response) {
      NotifyMsg m;
      if (deserialize_notify_msg(response, m)) {
        volatile size_t sink = m.name.size() + m.msg.size();
        (void)sink;
      }
    });
  }
  // Read the requests so closing our end sends a FIN, not a reset.
  for (int i = 0; i < kRequests; ++i) {
    char frame[4 + 12];
    if (!recv_all(s, frame, sizeof(frame))) break;
  }

  size_t sent = 0;
  while (sent < size) {
    ssize_t n = send(s, data + sent, size - sent, MSG_NOSIGNAL);
    if (n <= 0) break;
    sent += n;
  }
  close(s);

  // The client closes the connection when it reads EOF.
  while (client->get_connection_count() != 0) std::this_thread::yield();
  return 0;
}
