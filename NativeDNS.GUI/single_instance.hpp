#pragma once

#include <QObject>
#include <QLocalServer>
#include <QLockFile>
#include <functional>
#include <optional>

class SingleInstanceGuard final : public QObject {
public:
    struct ActivationRequest {
        bool diagnostic = false;
        qint64 senderPid = 0;
        QString senderCommand;
    };

    explicit SingleInstanceGuard(QObject* parent = nullptr);

    // Returns true only for the primary GUI instance. Secondary instances
    // notify the primary process and must exit immediately.
    bool acquire(bool activateExisting, bool diagnostic = false);
    void setActivationHandler(std::function<void(bool)> handler);
    void setActivationRequestHandler(std::function<void(const ActivationRequest&)> handler);

private:
    static QString lockFilePath();
    static QString serverName();
    bool notifyExisting(bool activateExisting, bool diagnostic) const;
    void acceptPendingConnections();

    QLockFile lock_;
    QLocalServer server_;
    std::function<void(const ActivationRequest&)> activationHandler_;
    std::optional<ActivationRequest> pendingActivation_;
};
