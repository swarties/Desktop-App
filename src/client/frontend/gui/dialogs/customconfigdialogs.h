#pragma once

#include <QString>

class QWidget;

namespace CustomConfigDialogs {

struct UriInput
{
    QString name;
    QString content;
};

// Returns false when the user cancels; otherwise outInput has the trimmed URI/JSON and optional name.
bool promptUri(QWidget *parent, UriInput *outInput);

// Filename base used for a saved custom config (never includes path or secret material).
QString sanitizeConfigBaseName(const QString &name);
QString deriveConfigBaseName(const QString &uriOrJson);

} // namespace CustomConfigDialogs
