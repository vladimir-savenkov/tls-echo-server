#include "server.h"
#include "log_payload.h"
#include <openssl/ssl.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <string>
#include <utility>

namespace {

// Пауза повтора accept после подряд идущих ошибок: 100, 200, 400, 800 мс и
// далее 800 мс — быстрое восстановление после разовой ошибки без busy-loop
// при длительном исчерпании ресурса (EMFILE).
std::chrono::milliseconds accept_retry_delay(std::size_t consecutive_errors) {
    const auto doublings = std::min<std::size_t>(consecutive_errors, 3);
    return std::chrono::milliseconds(100 << doublings);
}

// Порция слива отвергнутой нагрузки: буфер сессии не растёт по клиентской
// длине (то же ограничение аллокаций, что и лимит max_payload), а весь
// максимальный пакет умещается в 16 чтений (65535 / 4096).
constexpr std::size_t drain_chunk_size = 4096;

}  // namespace

void enable_tls_session_cache(boost::asio::ssl::context& ssl_context) {
    SSL_CTX* context = ssl_context.native_handle();
    // Session id context обязателен: без него OpenSSL не кеширует серверные
    // сессии и resumption по session id (TLS 1.2) не работает. OpenSSL
    // копирует строку в контекст (лимит — 32 байта).
    const std::string session_id_context = "tls-echo-server";
    SSL_CTX_set_session_id_context(
        context, reinterpret_cast<const unsigned char*>(session_id_context.data()),
        static_cast<unsigned int>(session_id_context.size()));
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_SERVER);
    SSL_CTX_set_timeout(context, 300);
}

TlsServer::TlsServer(boost::asio::io_context& io_context,
                     std::shared_ptr<boost::asio::ssl::context> ssl_context, unsigned short port,
                     std::shared_ptr<spdlog::logger> logger, ServerOptions options)
    : io_context_(io_context), control_strand_(boost::asio::make_strand(io_context)),
      acceptor_(io_context), ssl_context_(std::move(ssl_context)), logger_(std::move(logger)),
      drain_timer_(control_strand_), retry_timer_(control_strand_), options_(std::move(options)),
      port_(port) {
    if (!ssl_context_ || options_.max_connections == 0 || options_.max_payload > 65535 ||
        options_.operation_timeout.count() <= 0 || options_.shutdown_timeout.count() <= 0) {
        throw std::invalid_argument("Invalid TLS context, server limits or timeouts");
    }
    // Семейство сокета определяется адресом привязки; по умолчанию это IPv4
    // 0.0.0.0 — прежнее поведение. IPv6-адрес включает dual-stack: один
    // сокет принимает соединения обоих семейств.
    const auto protocol =
        options_.bind_address.is_v6() ? boost::asio::ip::tcp::v6() : boost::asio::ip::tcp::v4();
    try {
        acceptor_.open(protocol);
        if (options_.bind_address.is_v6()) {
            acceptor_.set_option(boost::asio::ip::v6_only(false));
        }
        acceptor_.set_option(boost::asio::socket_base::reuse_address(true));
        acceptor_.bind({options_.bind_address, port});
        acceptor_.listen();
    } catch (const boost::system::system_error& error) {
        // Недоступный на хосте адрес привязки — ошибка конфигурации, а не
        // откат на другой адрес: пользователь должен увидеть точную причину.
        throw std::runtime_error("cannot bind " + options_.bind_address.to_string() + ": " +
                                 error.code().message());
    }
    port_ = acceptor_.local_endpoint().port();
    logger_->info("Server starting on port {}", port_);
    do_accept();
}

TlsServer::~TlsServer() {
    boost::system::error_code ignored;
    acceptor_.close(ignored);
}

void TlsServer::run() { io_context_.run(); }

ServerStats TlsServer::stats() const {
    return {accepted_.load(),       rejected_.load(),     accept_errors_.load(),
            timed_out_.load(),      oversized_.load(),    protocol_errors_.load(),
            packets_echoed_.load(), bytes_echoed_.load(), active_.load()};
}

void TlsServer::stop() {
    boost::asio::dispatch(control_strand_, [this] {
        if (stopping_) return;
        stopping_ = true;
        boost::system::error_code ignored;
        acceptor_.close(ignored);
        logger_->info("Stopping server; waiting for {} active session(s)", sessions_.size());
        if (sessions_.empty()) return;
        drain_timer_.expires_after(options_.shutdown_timeout);
        drain_timer_.async_wait([this](boost::system::error_code error) {
            if (error) return;
            logger_->warn("Shutdown deadline: closing {} session(s)", sessions_.size());
            // Закрываем сокеты и обрабатываем отменённые операции до выхода io.run().
            for (const auto& entry : sessions_) entry.second->cancel();
        });
    });
}

void TlsServer::force_stop() {
    boost::asio::dispatch(control_strand_, [this] {
        // Отменяем таймер drain: его обработчик больше не нужен, закрываем всё сами.
        drain_timer_.cancel();
        stopping_ = true;
        boost::system::error_code ignored;
        acceptor_.close(ignored);
        logger_->warn("Forcing server stop; closing {} active session(s)", sessions_.size());
        // Закрываем сокеты и обрабатываем отменённые операции до выхода io.run().
        for (const auto& entry : sessions_) entry.second->cancel();
    });
}

void TlsServer::reload_ssl_context(std::shared_ptr<boost::asio::ssl::context> new_context) {
    if (!new_context) {
        throw std::invalid_argument("Reloaded TLS context must not be null");
    }
    // Обмен на control_strand_: сессии создаются в do_accept на том же
    // strand, поэтому accept никогда не увидит полузаменённый указатель.
    // Старый контекст доживает в shared_ptr своих активных сессий.
    boost::asio::post(control_strand_, [this, new_context = std::move(new_context)]() mutable {
        ssl_context_ = std::move(new_context);
        logger_->info("TLS context reloaded; new sessions use the new certificate");
    });
}

void TlsServer::session_finished(uint64_t id, EndReason reason) {
    boost::asio::post(control_strand_, [this, id, reason] {
        sessions_.erase(id);
        active_ = sessions_.size();
        switch (reason) {
            case EndReason::normal: break;
            case EndReason::timed_out: ++timed_out_; break;
            case EndReason::oversize: ++oversized_; break;
            case EndReason::protocol_error: ++protocol_errors_; break;
        }
        if (stopping_ && sessions_.empty()) {
            drain_timer_.cancel();
        }
    });
}

void TlsServer::do_accept() {
    acceptor_.async_accept(boost::asio::bind_executor(
        control_strand_,
        [this](boost::system::error_code error, boost::asio::ip::tcp::socket socket) {
            if (stopping_) return;
            if (error) {
                // Ошибка accept (например, EMFILE при исчерпании дескрипторов)
                // без паузы превращается в busy-loop: поток ошибок и 100% CPU.
                // Повтор через растущую паузу 100..800 мс; первая ошибка серии
                // и каждая десятая логируются, чтобы не заспамить журнал.
                const bool first = consecutive_accept_errors_ == 0;
                const auto delay = accept_retry_delay(consecutive_accept_errors_);
                ++consecutive_accept_errors_;
                ++accept_errors_;
                if (first || consecutive_accept_errors_ % 10 == 0) {
                    logger_->error("Accept error (attempt {}): {}; retrying in {} ms",
                                   consecutive_accept_errors_, error.message(), delay.count());
                }
                retry_timer_.expires_after(delay);
                retry_timer_.async_wait([this](boost::system::error_code timer_error) {
                    if (timer_error || stopping_) return;
                    do_accept();
                });
                return;
            }
            consecutive_accept_errors_ = 0;
            if (sessions_.size() >= options_.max_connections) {
                ++rejected_;
                boost::system::error_code ignored;
                socket.close(ignored);
            } else {
                const auto id = ++next_session_;
                auto session = std::make_shared<Session>(
                    io_context_, std::move(socket), ssl_context_, logger_, options_, id,
                    &packets_echoed_, &bytes_echoed_,
                    [this, id](EndReason reason) { session_finished(id, reason); });
                sessions_.emplace(id, session);
                ++accepted_;
                active_ = sessions_.size();
                session->start();
            }
            do_accept();
        }));
}

TlsServer::Session::Session(boost::asio::io_context& io, boost::asio::ip::tcp::socket socket,
                            std::shared_ptr<boost::asio::ssl::context> ssl,
                            std::shared_ptr<spdlog::logger> logger, ServerOptions options,
                            uint64_t session_id, std::atomic<uint64_t>* echoed_packets,
                            std::atomic<uint64_t>* echoed_bytes,
                            std::function<void(EndReason)> on_finished)
    : strand_(boost::asio::make_strand(io)), ssl_context_(std::move(ssl)),
      socket_(std::move(socket), *ssl_context_), deadline_(strand_), logger_(std::move(logger)),
      options_(std::move(options)), session_id_(session_id), echoed_packets_(echoed_packets),
      echoed_bytes_(echoed_bytes), on_finished_(std::move(on_finished)) {
    boost::system::error_code endpoint_error;
    const auto remote = socket_.lowest_layer().remote_endpoint(endpoint_error);
    if (!endpoint_error)
        remote_ = remote.address().to_string() + ":" + std::to_string(remote.port());
    // TCP_NODELAY: без него алгоритм Нагла придерживает хвостовые сегменты
    // ответов до ACK клиента, и паузы delayed-ACK ядра (до 40 мс на Linux,
    // 200 мс на Windows) попадают в измеряемые задержки echo.
    boost::system::error_code nodelay_error;
    socket_.lowest_layer().set_option(boost::asio::ip::tcp::no_delay(true), nodelay_error);
    if (nodelay_error) {
        logger_->warn("Session {}: cannot disable Nagle algorithm: {}", session_id_,
                      nodelay_error.message());
    } else {
        logger_->debug("Session {} TCP_NODELAY enabled", session_id_);
    }
}

void TlsServer::Session::arm(const char* stage) {
    logger_->debug("Session {} ({}): {} scheduled", session_id_, remote_, stage);
    deadline_.arm(options_.operation_timeout, [self = shared_from_this(), stage] {
        self->logger_->warn("Session {} ({}): {} timed out", self->session_id_, self->remote_,
                            stage);
        self->finish(EndReason::timed_out);
    });
}

bool TlsServer::Session::failed(boost::system::error_code error) {
    deadline_.cancel();
    if (finished_) return true;
    if (error) {
        logger_->debug("Session {} ({}): operation failed: {}", session_id_, remote_,
                       error.message());
        finish();
        return true;
    }
    return false;
}

void TlsServer::Session::finish(EndReason reason) {
    if (finished_) return;
    finished_ = true;
    deadline_.cancel();
    boost::system::error_code ignored;
    socket_.lowest_layer().close(ignored);
    on_finished_(reason);
}

void TlsServer::Session::cancel() {
    boost::asio::dispatch(strand_, [self = shared_from_this()] { self->finish(); });
}

void TlsServer::Session::start() {
    boost::asio::dispatch(strand_, [self = shared_from_this()] {
        if (self->finished_) return;
        self->arm("TLS handshake");
        self->socket_.async_handshake(
            boost::asio::ssl::stream_base::server,
            boost::asio::bind_executor(self->strand_, [self](boost::system::error_code error) {
                if (!self->failed(error)) self->read_header();
            }));
    });
}

void TlsServer::Session::read_header() {
    arm("header read");
    boost::asio::async_read(
        socket_, boost::asio::buffer(header_buf_),
        boost::asio::bind_executor(strand_, [self = shared_from_this()](
                                                boost::system::error_code error, std::size_t size) {
            if (!self->finished_ && error == boost::asio::error::eof && size == 0) {
                self->deadline_.cancel();
                self->shutdown();
                return;
            }
            if (self->failed(error)) return;
            PacketHeader header{};
            std::memcpy(&header, self->header_buf_.data(), sizeof(header));
            const uint16_t received_magic = wire::from_network16(header.magic);
            if (received_magic != protocol_magic || header.version != protocol_version ||
                header.flags != protocol_flags_none) {
                self->logger_->warn(
                    "Session {} ({}): protocol header mismatch: "
                    "magic={:#06x}, version={}, flags={:#04x}",
                    self->session_id_, self->remote_, received_magic, header.version, header.flags);
                if (received_magic == protocol_magic) {
                    // Наша семья протокола: длина в заголовке достоверна —
                    // сливаем заявленную нагрузку, чтобы клиент дописал запрос и
                    // прочитал уведомление до RST от закрытия с непрочитанными данными.
                    self->drain_rejected(packet_error_protocol, EndReason::protocol_error,
                                         wire::from_network16(header.len));
                } else {
                    // Чужой протокол: длина из мусорного заголовка недостоверна,
                    // сливать нечего — уведомление уходит best-effort.
                    self->send_error(packet_error_protocol, EndReason::protocol_error);
                }
                return;
            }
            self->current_id_ = wire::from_network32(header.id);
            self->expected_len_ = wire::from_network16(header.len);
            self->expected_crc_ = wire::from_network32(header.crc);
            if (self->expected_len_ > self->options_.max_payload) {
                self->logger_->warn("Session {} ({}): payload {} exceeds server limit {}",
                                    self->session_id_, self->remote_, self->expected_len_,
                                    self->options_.max_payload);
                // Слив отвергнутой нагрузки перед уведомлением — то же
                // обоснование, что и для протокольной ошибки выше.
                self->drain_rejected(packet_error_oversize, EndReason::oversize,
                                     self->expected_len_);
                return;
            }
            self->payload_buf_.resize(self->expected_len_);
            self->read_payload();
        }));
}

void TlsServer::Session::read_payload() {
    arm("payload read");
    boost::asio::async_read(
        socket_, boost::asio::buffer(payload_buf_),
        boost::asio::bind_executor(strand_, [self = shared_from_this()](
                                                boost::system::error_code error, std::size_t size) {
            if (self->failed(error)) return;
            if (calculate_crc32(self->payload_buf_.data(), size) != self->expected_crc_) {
                self->logger_->warn("Session {} ({}): CRC mismatch for packet id={}",
                                    self->session_id_, self->remote_, self->current_id_);
                self->finish();
                return;
            }
            if (self->logger_->should_log(spdlog::level::debug)) {
                self->logger_->debug("Session {} ({}) received id={}, data=\"{}\"",
                                     self->session_id_, self->remote_, self->current_id_,
                                     escape_log_payload(self->payload_buf_));
            }
            self->write_response();
        }));
}

void TlsServer::Session::write_response() {
    if (logger_->should_log(spdlog::level::debug)) {
        logger_->debug("Session {} ({}) sending id={}, data=\"{}\"", session_id_, remote_,
                       current_id_, escape_log_payload(payload_buf_));
    }
    // Echo-ответ байт-в-байт совпадает с принятыми данными: header_buf_ уже
    // содержит id/len/crc в сетевом порядке, payload_buf_ — данные. Пишем оба
    // буфера одной операцией без промежуточных копий и аллокаций. Asio
    // копирует объект-последовательность внутрь операции, а сами данные —
    // члены Session, чей lifetime держит захват self в обработчике.
    arm("response write");
    const std::array<boost::asio::const_buffer, 2> response_buffers{
        boost::asio::buffer(header_buf_), boost::asio::buffer(payload_buf_)};
    boost::asio::async_write(
        socket_, response_buffers,
        boost::asio::bind_executor(
            strand_, [self = shared_from_this()](boost::system::error_code error, std::size_t) {
                if (self->failed(error)) return;
                // Ответ записан полностью: учитываем пакет и его полезные байты
                // (заголовок не входит). Сессии живут на разных strand'ах, поэтому
                // счётчики сервера атомарные — конкурентный ++ безопасен.
                ++*self->echoed_packets_;
                *self->echoed_bytes_ += self->expected_len_;
                self->read_header();
            }));
}

// Слив отвергнутой нагрузки фиксированными порциями: буфер не растёт по
// клиентской длине — то же ограничение аллокаций, что и лимит max_payload.
// Слив даёт клиенту дописать запрос полностью и получить уведомление:
// закрытие сокета с непрочитанными данными шлёт TCP RST, который отбрасывает
// уже записанные клиенту байты. Разрыв соединения во время слива причину
// отказа не отменяет.
void TlsServer::Session::drain_rejected(uint32_t error_code, EndReason reason, uint32_t remaining) {
    if (remaining == 0) {
        send_error(error_code, reason);
        return;
    }
    payload_buf_.resize(std::min<std::size_t>(remaining, drain_chunk_size));
    arm("rejected payload drain");
    boost::asio::async_read(
        socket_, boost::asio::buffer(payload_buf_),
        boost::asio::bind_executor(
            strand_, [self = shared_from_this(), error_code, reason, remaining](
                         boost::system::error_code error, std::size_t received) {
                if (error) {
                    self->finish(reason);  // разрыв слива не отменяет причину отказа
                    return;
                }
                const uint32_t left = remaining - static_cast<uint32_t>(received);
                if (left != 0) {
                    self->drain_rejected(error_code, reason, left);
                    return;
                }
                self->send_error(error_code, reason);
            }));
}

// Уведомление об ошибке — best-effort: закрытие соединения не зависит от
// успеха записи, обработчик завершает сессию при любом исходе. Формат пакета
// строит Packet::make_error — единый источник для сервера и тестов.
void TlsServer::Session::send_error(uint32_t error_code, EndReason reason) {
    const auto notification = Packet::make_error(error_code).serialize();
    std::memcpy(error_buf_.data(), notification.data(), error_buf_.size());
    logger_->debug("Session {} ({}): sending error notification: code={} ({})", session_id_,
                   remote_, error_code, packet_error_name(error_code));
    arm("error notification write");
    boost::asio::async_write(
        socket_, boost::asio::buffer(error_buf_),
        boost::asio::bind_executor(strand_, [self = shared_from_this(), reason](
                                                boost::system::error_code error, std::size_t) {
            if (error) {
                self->logger_->debug("Session {} ({}): error notification write failed: {}",
                                     self->session_id_, self->remote_, error.message());
            }
            self->finish(reason);
        }));
}

void TlsServer::Session::shutdown() {
    arm("TLS shutdown");
    socket_.async_shutdown(boost::asio::bind_executor(
        strand_, [self = shared_from_this()](boost::system::error_code error) {
            if (!self->failed(error)) self->finish();
        }));
}
