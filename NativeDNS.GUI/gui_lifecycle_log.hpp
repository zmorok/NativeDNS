#pragma once

#include <QString>

QString guiLifecycleLogPath();
void appendGuiLifecycleLog(const QString& event, const QString& details = {});
