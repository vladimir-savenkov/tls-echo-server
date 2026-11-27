#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/json.hpp>
#include <boost/program_options.hpp>
#include <boost/thread.hpp>
#include <openssl/ssl.h>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>
#include "client.h"
#include "logger.h"

namespace po = boost::program_options;

namespace {

// Снимок параметров и итогов прогона: main заполняет структуру по мере
// сбора метрик, а сериализация и запись отчёта отделены от оркестрации.
struct ClientRunReport {
    std::string host;
    unsigned short port = 0;
    int clients = 0;
    int threads = 0;
    int packets = 0;  // в режиме длительности не имеет смысла — пишется null
    int duration_s = 0;
    std::size_t window = 1;
    std::optional<std::size_t> payload_size;
    int timeout_ms = 0;
    bool resume = false;
    int completed_clients = 0;
    int resumed_sessions = 0;
    std::uint64_t packets_received = 0;
    std::uint64_t bytes_received = 0;
    std::int64_t elapsed_ms = 0;
    double seconds = 0;
    LatencyStats request_latency;
    LatencyStats setup_latency;
};

boost::json::object to_json(const ClientRunReport& report) {
    boost::json::object parameters;
    parameters["clients"] = report.clients;
    parameters["threads"] = report.threads;
    if (report.duration_s > 0) {
        parameters["packets"] = nullptr;
        parameters["duration_s"] = report.duration_s;
    } else {
        parameters["packets"] = report.packets;
        parameters["duration_s"] = 0;
    }
    parameters["window"] = static_cast<std::uint64_t>(report.window);
    if (report.payload_size) {
        parameters["payload_size"] = static_cast<std::uint64_t>(*report.payload_size);
    } else {
        parameters["payload_size"] = nullptr;
    }
    parameters["timeout_ms"] = report.timeout_ms;
    parameters["resume"] = report.resume;

    const auto latency_json = [](const LatencyStats& stats) {
        boost::json::object latency;
        latency["p50"] = stats.percentile(0.50);
        latency["p95"] = stats.percentile(0.95);
        latency["p99"] = stats.percentile(0.99);
        latency["samples"] = stats.count();
        return latency;
    };

    boost::json::object results;
    results["completed_clients"] = report.completed_clients;
    results["resumed_sessions"] = report.resumed_sessions;
    results["packets_received"] = report.packets_received;
    results["bytes_received"] = report.bytes_received;
    results["elapsed_ms"] = report.elapsed_ms;
    results["throughput_packets_per_s"] =
        static_cast<double>(report.packets_received) / report.seconds;
    results["throughput_mib_per_s"] =
        static_cast<double>(report.bytes_received) / (1024 * 1024) / report.seconds;
    results["request_latency_us"] = latency_json(report.request_latency);
    results["setup_latency_us"] = latency_json(report.setup_latency);

    boost::json::object json;
    json["host"] = report.host;
    json["port"] = report.port;
    json["parameters"] = std::move(parameters);
    json["results"] = std::move(results);
    return json;
}

// Путь "-" пишет отчёт в stdout (вперемешку с журналом — для разбора
// лучше файл). false — файл не открылся.
bool write_json_report(const std::string& path, const boost::json::object& json) {
    if (path == "-") {
        std::cout << boost::json::serialize(json) << "\n";
        return true;
    }
    std::ofstream report(path, std::ios::trunc);
    if (!report) return false;
    report << boost::json::serialize(json) << "\n";
    return true;
}

}  // namespace

// Монолитный main: парсинг, валидация и оркестрация клиентов — единый поток
// запуска читается целиком; разбиение на помощники сложность не снизит.
int main(int argc, char* argv[]) {  // NOLINT(readability-function-cognitive-complexity)
    try {
        // --- 1. Парсинг аргументов ---
        po::options_description desc("C++ TLS Client");
        desc.add_options()("help", "show help message")("host,h",
                                                        po::value<std::string>()->required(),
                                                        "server host (required; e.g., localhost)")(
            "port,p", po::value<unsigned short>()->default_value(8443), "server port")(
            "clients", po::value<int>()->default_value(1),
            "number of concurrent connections (positive)")("packets,n",
                                                           po::value<int>()->default_value(5),
                                                           "number of packets to send (positive)")(
            "cert,c", po::value<std::string>(),
            "trusted CA certificate (default: system trust store)")(
            "insecure", "disable TLS certificate verification for local tests")(
            "resume",
            "reuse the TLS session of the first connection for the rest (session resumption)")(
            "timeout-ms", po::value<int>()->default_value(10000),
            "deadline per network operation, milliseconds")("payload-size", po::value<int>(),
                                                            "binary payload size, 0..65535 bytes")(
            "duration", po::value<int>()->default_value(0),
            "run each connection for this many seconds instead of packet count")(
            "window", po::value<int>()->default_value(8),
            "pipelining window for --duration mode, 1..1024 (1 = strict request/response)")(
            "threads,t", po::value<int>()->default_value(1),
            "number of I/O worker threads (positive)")(
            "log-file,l", po::value<std::string>()->default_value("client.log"), "log file path")(
            "log-append", "append to the log file instead of truncating it on start")(
            "json", po::value<std::string>(),
            "write a machine-readable JSON report to the given path ('-' for stdout)")(
            "log-level", po::value<std::string>()->default_value("info"), "log level");

        po::variables_map vm;
        po::store(po::parse_command_line(argc, argv, desc), vm);

        if (vm.count("help") > 0) {
            std::cout << desc << "\n";
            return 0;
        }

        po::notify(vm);

        std::string host = vm["host"].as<std::string>();
        unsigned short port = vm["port"].as<unsigned short>();
        int client_count = vm["clients"].as<int>();
        int packet_count = vm["packets"].as<int>();
        int thread_count = vm["threads"].as<int>();
        if (client_count <= 0) {
            std::cerr << "Argument parsing error: --clients must be positive\n";
            return 1;
        }
        if (packet_count <= 0) {
            std::cerr << "Argument parsing error: --packets must be positive\n";
            return 1;
        }
        if (thread_count <= 0) {
            std::cerr << "Argument parsing error: --threads must be positive\n";
            return 1;
        }
        const int timeout_ms = vm["timeout-ms"].as<int>();
        const int duration = vm["duration"].as<int>();
        const int window = vm["window"].as<int>();
        if (timeout_ms <= 0 || duration < 0 || window < 1 ||
            window > static_cast<int>(max_client_window) ||
            (vm.count("payload-size") > 0 &&
             (vm["payload-size"].as<int>() < 0 || vm["payload-size"].as<int>() > 65535)) ||
            (vm.count("insecure") > 0 && vm.count("cert") > 0) ||
            (duration > 0 && !vm["packets"].defaulted())) {
            std::cerr << "Argument parsing error: check --timeout-ms, --payload-size, "
                         "--duration, --window; --cert/--insecure and --duration/--packets "
                         "are mutually exclusive\n";
            return 1;
        }
        TlsClientOptions client_options;
        client_options.timeout = std::chrono::milliseconds(timeout_ms);
        client_options.run.duration = std::chrono::seconds(duration);
        client_options.run.window = static_cast<std::size_t>(window);
        if (vm.count("payload-size") > 0) {
            client_options.run.payload_size =
                static_cast<std::size_t>(vm["payload-size"].as<int>());
        }
        std::string log_file = vm["log-file"].as<std::string>();
        const bool log_append = vm.count("log-append") > 0;
        std::string log_level_str = vm["log-level"].as<std::string>();

        // --- 2. Настройка Логгера ---
        // Общая политика (очередь overrun_oldest, flush на warn) — в logger.h;
        // --log-append дописывает журнал, без флага файл усекается.
        auto logger = make_logger("client", log_file, log_append);
        logger->set_level(log_level_from_string(log_level_str, *logger));

        // Окно pipelining имеет смысл только в режиме --duration: счётный
        // режим держит строгий запрос/ответ ради честных измерений задержки.
        if (duration == 0 && !vm["window"].defaulted() && window != 1) {
            logger->warn(
                "Pipelining window applies to --duration mode only; "
                "using strict request/response");
        }

        logger->info("Starting {} clients with {} worker threads, {} packets each; target {}:{}",
                     client_count, thread_count, packet_count, host, port);

        // --- 3. Инициализация контекста ---
        boost::asio::io_context io_context;
        // Отдельные trust store исключают конкурентное изменение ленивых
        // X509-кешей системной OpenSSL 3.0 при проверке сертификатов.
        std::vector<std::unique_ptr<boost::asio::ssl::context>> ssl_contexts;
        ssl_contexts.reserve(static_cast<std::size_t>(client_count));
        for (int index = 0; index < client_count; ++index) {
            // Пол TLS 1.2, потолок открыт: negotiate доходит до TLS 1.3 и выше,
            // поддерживаемых OpenSSL. Фиксация только 1.2 (tlsv12_client) отрезала
            // бы 1-RTT handshake TLS 1.3, влияющий на измеряемую задержку
            // DNS + TCP + TLS; пол ниже 1.2 недопустим (RFC 8996).
            auto context =
                std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tls_client);
            SSL_CTX_set_min_proto_version(context->native_handle(), TLS1_2_VERSION);
            if (vm.count("insecure") > 0) {
                context->set_verify_mode(boost::asio::ssl::verify_none);
            } else {
                context->set_verify_mode(boost::asio::ssl::verify_peer);
                if (vm.count("cert") > 0)
                    context->load_verify_file(vm["cert"].as<std::string>());
                else
                    context->set_default_verify_paths();
            }
            ssl_contexts.push_back(std::move(context));
        }
        if (vm.count("insecure") > 0)
            logger->warn("TLS certificate verification is disabled (--insecure)");

        // Храним клиентов до завершения всех операций, включая отменённые.
        std::vector<std::unique_ptr<TlsClient>> clients;
        clients.reserve(static_cast<std::size_t>(client_count));
        // Общий цикл событий и пул потоков для текущей волны клиентов.
        auto run_pool = [&io_context, thread_count] {
            std::vector<std::thread> workers;
            workers.reserve(static_cast<std::size_t>(thread_count - 1));
            for (int index = 1; index < thread_count; ++index) {
                workers.emplace_back([&io_context]() { io_context.run(); });
            }
            io_context.run();
            for (auto& worker : workers) {
                worker.join();
            }
        };
        const auto started_at = std::chrono::steady_clock::now();
        // Primer-соединение: при --resume первое соединение проходит полный
        // handshake, а его сессию получают остальные клиенты. TLS 1.3 шлёт
        // ticket после handshake, поэтому захват — после завершения обмена.
        clients.push_back(std::make_unique<TlsClient>(io_context, *ssl_contexts[0], host, port,
                                                      logger, 1, client_options));
        clients.back()->start(packet_count);
        run_pool();
        if (vm.count("resume") > 0 && client_count > 1) {
            auto shared_session = clients.front()->session();
            if (shared_session && SSL_SESSION_is_resumable(shared_session.get()) != 0) {
                client_options.resume_session = std::move(shared_session);
                logger->info("TLS session captured; remaining {} client(s) will resume it",
                             client_count - 1);
            } else {
                logger->warn("TLS session is not resumable; remaining clients use full handshakes");
            }
        }
        for (int index = 1; index < client_count; ++index) {
            clients.push_back(std::make_unique<TlsClient>(
                io_context, *ssl_contexts[static_cast<std::size_t>(index)], host, port, logger,
                index + 1, client_options));
            clients.back()->start(packet_count);
        }
        if (client_count > 1) {
            io_context.restart();
            run_pool();
        }

        int completed_clients = 0;
        int resumed_clients = 0;
        std::uint64_t packets_received = 0;
        std::uint64_t bytes_received = 0;
        LatencyStats request_latency;
        LatencyStats setup_latency;
        for (std::size_t index = 0; index < clients.size(); ++index) {
            const auto& client = clients[index];
            packets_received += client->packets_received();
            bytes_received += client->bytes_received();
            request_latency.merge(client->latency());
            if (client->setup_microseconds() > 0)
                setup_latency.record(client->setup_microseconds());
            if (client->session_reused()) ++resumed_clients;
            if (client->succeeded()) {
                ++completed_clients;
            } else {
                logger->error("Client {} failed: {}", index + 1, client->failure_reason());
            }
        }
        if (vm.count("resume") > 0)
            logger->info("TLS sessions resumed: {}/{}", resumed_clients, client_count);

        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started_at);
        const auto expected =
            duration > 0 ? std::string("duration")
                         : std::to_string(static_cast<std::uint64_t>(client_count) * packet_count);
        logger->info("Completed clients: {}/{}; packets received: {}/{}; elapsed: {} ms",
                     completed_clients, client_count, packets_received, expected, elapsed.count());
        const double seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - started_at).count();
        logger->info("Throughput: {:.2f} packets/s; {:.2f} MiB/s (echo, useful payload)",
                     static_cast<double>(packets_received) / seconds,
                     static_cast<double>(bytes_received) / (1024 * 1024) / seconds);
        logger->info("Request latency, us (upper bounds): p50={:.2f}, p95={:.2f}, p99={:.2f}",
                     request_latency.percentile(0.50), request_latency.percentile(0.95),
                     request_latency.percentile(0.99));
        logger->info("DNS + TCP + TLS, us (upper bounds): p50={:.2f}, p95={:.2f}, p99={:.2f}",
                     setup_latency.percentile(0.50), setup_latency.percentile(0.95),
                     setup_latency.percentile(0.99));

        // --- 4. JSON-отчёт для регрессионных бенчмарков ---
        if (vm.count("json") > 0) {
            ClientRunReport report;
            report.host = host;
            report.port = port;
            report.clients = client_count;
            report.threads = thread_count;
            report.packets = packet_count;
            report.duration_s = duration;
            report.window = effective_window(client_options.run);
            report.payload_size = client_options.run.payload_size;
            report.timeout_ms = timeout_ms;
            report.resume = vm.count("resume") > 0;
            report.completed_clients = completed_clients;
            report.resumed_sessions = resumed_clients;
            report.packets_received = packets_received;
            report.bytes_received = bytes_received;
            report.elapsed_ms = elapsed.count();
            report.seconds = seconds;
            report.request_latency = request_latency;
            report.setup_latency = setup_latency;
            const std::string json_path = vm["json"].as<std::string>();
            if (!write_json_report(json_path, to_json(report))) {
                std::cerr << "Cannot open JSON report path: " << json_path << "\n";
                return 1;
            }
            if (json_path != "-") logger->info("JSON report written to {}", json_path);
        }
        return completed_clients == client_count ? 0 : 1;

    } catch (const po::error& e) {
        std::cerr << "Argument parsing error: " << e.what() << "\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "Exception: " << e.what() << "\n";
        return 1;
    }
}
