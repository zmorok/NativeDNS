#pragma once
#include <QtGlobal>
class QApplication;
class QWidget;

// Promote newly shown main windows/dialogs, leaving background/tray launches hidden.
inline constexpr const char* kSuppressAutoActivateProperty = "nativednsSuppressAutoActivate";
void installWindowActivation(QApplication& application);
void setSuppressAutoActivate(QWidget& window, bool suppress);
void activateApplicationWindow(QWidget& window);
// The user-triggered secondary launch can grant the existing GUI permission
// to become foreground before sending its activation command.
void allowApplicationForeground(qint64 processId);

namespace window_platform {
void activate(QWidget& window);
}
