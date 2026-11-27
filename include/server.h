#pragma once

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <unordered_map>
#include "operation_deadline.h"
#include "protocol.h"
#include "spdlog/spdlog.h"

struct ServerOptions {
    std::size_t max_connections = 1024;
    std::size_t max_payload = 65535;
    std::chrono::milliseconds operation_timeout{10000};
    std::chrono::milliseconds shutdown_timeout{5000};
    // Адрес привязки задаёт семейство сокета: IPv4 (по умолчанию 0.0.0.0 —
    // все интерфейсы) или IPv6. IPv6-адрес открывает dual-stack: один сокет
    // принимает соединения обоих семейств (v6_only = false).
    boost::asio::ip::address bind_address{boost::asio::ip::address_v4::any()};
};

struct ServerStats {
    uint64_t accepted = 0;
    uint64_t rejected = 0;
    uint64_t accept_errors = 0;
    uint64_t timed_out = 0;
    uint64_t oversized = 0;
    uint64_t protocol_errors = 0;
    uint64_t packets_echoed = 0;
    uint64_t bytes_echoed = 0;
    uint64_t active = 0;
};

// Включает серверный кеш TLS-сессий (session resumption): session id context
// обязателен — без него OpenSSL не кеширует сессии; таймаут кеша 300 с.
// Для TLS 1.3 ticket-ключ OpenSSL эфемерный: resumption живёт в пределах
// процесса сервера, перезапуск инвалидирует выданные ticket'ы.
void enable_tls_session_cache(boost::asio::ssl::context& ssl_context);

// Владелец хранит сервер до обработки всех операций, включая отменённые.
class TlsServer {
public:
    // TLS-контекст передаётся по shared_ptr: ротация сертификата
    // (reload_ssl_context) заменяет его для новых сессий, а активные
    // сессии держат свою копию указателя на прежний контекст.
    explicit TlsServer(boost::asio::io_context& io_context,
                       std::shared_ptr<boost::asio::ssl::context> ssl_context, unsigned short port,
                       std::shared_ptr<spdlog::logger> logger, ServerOptions options = {});
    ~TlsServer();
    void run();
    // Мягкая остановка: акцептор закрывается, активным сессиям даётся
    // options.shutdown_timeout на завершение, затем их сокеты закрываются.
    void stop();
    // Принудительная остановка: акцептор и сокеты всех сессий закрываются
    // немедленно, без ожидания drain. Повторный вызов stop() игнорируется.
    void force_stop();
    // Замена TLS-контекста для новых сессий (ротация сертификата): обмен
    // диспетчеризуется на control_strand_, поэтому с созданием сессий в
    // do_accept не гонится; активные сессии дорабатывают на старом контексте.
    void reload_ssl_context(std::shared_ptr<boost::asio::ssl::context> new_context);
    unsigned short port() const { return port_; }
    ServerStats stats() const;

private:
    class Session;
    // Причина завершения сессии — определяет, какой счётчик статистики
    // инкрементируется в session_finished.
    enum class EndReason : std::uint8_t { normal, timed_out, oversize, protocol_error };
    boost::asio::io_context& io_context_;
    boost::asio::strand<boost::asio::io_context::executor_type> control_strand_;
    boost::asio::ip::tcp::acceptor acceptor_;
    // Читается только на control_strand_ (do_accept и reload_ssl_context),
    // поэтому атомарность указателя не нужна.
    std::shared_ptr<boost::asio::ssl::context> ssl_context_;
    std::shared_ptr<spdlog::logger> logger_;
    boost::asio::steady_timer drain_timer_;
    boost::asio::steady_timer retry_timer_;
    ServerOptions options_;
    unsigned short port_;
    std::unordered_map<uint64_t, std::shared_ptr<Session>> sessions_;
    uint64_t next_session_ = 0;
    // Счётчик подряд идущих ошибок accept: управляет паузой повтора и
    // частотой логирования; сбрасывается при первом успешном accept.
    std::size_t consecutive_accept_errors_ = 0;
    bool stopping_ = false;
    std::atomic<uint64_t> accepted_{0}, rejected_{0}, accept_errors_{0}, timed_out_{0},
        oversized_{0}, protocol_errors_{0}, packets_echoed_{0}, bytes_echoed_{0}, active_{0};

    void do_accept();
    void session_finished(uint64_t id, EndReason reason);

    class Session : public std::enable_shared_from_this<Session> {
    public:
        Session(boost::asio::io_context& io, boost::asio::ip::tcp::socket socket,
                std::shared_ptr<boost::asio::ssl::context> ssl,
                std::shared_ptr<spdlog::logger> logger, ServerOptions options, uint64_t session_id,
                std::atomic<uint64_t>* echoed_packets, std::atomic<uint64_t>* echoed_bytes,
                std::function<void(EndReason)> on_finished);
        void start();
        void cancel();

    private:
        void arm(const char* stage);
        bool failed(boost::system::error_code error);
        void read_header();
        void read_payload();
        void write_response();
        // Слив отвергнутой нагрузки порциями, затем уведомление и закрытие.
        void drain_rejected(uint32_t error_code, EndReason reason, uint32_t remaining);
        void send_error(uint32_t error_code, EndReason reason);
        void shutdown();
        void finish(EndReason reason = EndReason::normal);

        boost::asio::strand<boost::asio::io_context::executor_type> strand_;
        // Сессия владеет своим TLS-контекстом: при ротации сертификата
        // сервер переключается на новый, а старый доживает вместе с сессией.
        std::shared_ptr<boost::asio::ssl::context> ssl_context_;
        boost::asio::ssl::stream<boost::asio::ip::tcp::socket> socket_;
        OperationDeadline deadline_;
        std::shared_ptr<spdlog::logger> logger_;
        ServerOptions options_;
        uint64_t session_id_ = 0;
        // Счётчики эхо-пакетов сервера: сессия инкрементирует их после
        // успешного полного завершения записи ответа.
        std::atomic<uint64_t>* echoed_packets_ = nullptr;
        std::atomic<uint64_t>* echoed_bytes_ = nullptr;
        std::function<void(EndReason)> on_finished_;
        // Адрес удалённой стороны фиксируется один раз при создании: позже сокет
        // может закрыться, и endpoint будет недоступен для логов.
        std::string remote_;
        bool finished_ = false;
        std::array<char, sizeof(PacketHeader)> header_buf_{};
        // Буфер пакета-уведомления; заполняется в send_error перед записью.
        std::array<char, sizeof(PacketHeader)> error_buf_{};
        std::string payload_buf_;
        uint32_t current_id_ = 0;
        uint16_t expected_len_ = 0;
        uint32_t expected_crc_ = 0;
    };
};
