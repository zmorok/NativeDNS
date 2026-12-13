#include "gui_lifecycle_log.hpp"

#include <nativedns/platform.hpp>

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <filesystem>
#include <mutex>

namespace {
constexpr qint64 kMaxGuiLifecycleLogBytes = 256 * 1024;

std::mutex& logMutex() {
    static std::mutex mutex;
    return mutex;
}

QString sanitizeLineField(QString text) {
    text.replace('\r', ' ');
    text.replace('\n', ' ');
    return text.trimmed();
}
} // namespace

QString guiLifecycleLogPath() {
    try {
        const auto path =
            nd::platform::application_root_directory() / "logs" / "gui-lifecycle.log";
        return QString::fromUtf8(nd::platform::path_to_utf8(path).c_str());
    } catch (...) {
        return {};
    }
}

void appendGuiLifecycleLog(const QString& event, const QString& details) {
    try {
        const QString path = guiLifecycleLogPath();
        if (path.isEmpty())
            return;

        std::lock_guard<std::mutex> lock(logMutex());

        const QFileInfo info(path);
        QDir().mkpath(info.absolutePath());

        if (info.exists() && info.size() >= kMaxGuiLifecycleLogBytes) {
            const QString rotatedPath = path + QStringLiteral(".1");
            QFile::remove(rotatedPath);
            if (!QFile::rename(path, rotatedPath))
                QFile::remove(path);
        }

        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text))
            return;

        QString line = QDateTime::currentDateTime().toString(Qt::ISODateWithMs) +
                       QStringLiteral(" pid=") +
                       QString::number(QCoreApplication::applicationPid()) +
                       QStringLiteral(" event=") + sanitizeLineField(event);
        const QString cleanDetails = sanitizeLineField(details);
        if (!cleanDetails.isEmpty()) {
            line += QLatin1Char(' ') + cleanDetails;
        }
        line += QLatin1Char('\n');

        file.write(line.toUtf8());
        file.flush();
    } catch (...) {
    }
}
