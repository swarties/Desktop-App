#include "customconfigdialogs.h"

#include <QDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QRegularExpression>
#include <QUrl>
#include <QVBoxLayout>

#include "commonwidgets/custommenulineedit.h"
#include "commonwidgets/customtexteditwidget.h"
#include "dpiscalemanager.h"
#include "graphicresources/fontmanager.h"
#include "graphicresources/imageresourcessvg.h"

namespace CustomConfigDialogs {

namespace {

constexpr int kMaxNameLength = 80;

const char *kDialogStyle = R"(
QFrame#customConfigCard {
    background-color: #090E19;
    border: 1px solid rgba(255, 255, 255, 38);
    border-radius: 10px;
}
QLabel#customConfigTitle {
    color: #FFFFFF;
}
QLabel#customConfigSubtitle {
    color: rgba(255, 255, 255, 150);
}
QLabel#customConfigLabel {
    color: rgba(255, 255, 255, 185);
}
QLabel#customConfigError {
    color: #FF6B6B;
}
QPushButton#customConfigClose {
    background: transparent;
    color: rgba(255, 255, 255, 160);
    border: none;
    font-size: 18px;
    padding: 0;
}
QPushButton#customConfigClose:hover {
    color: #FFFFFF;
}
QPushButton#customConfigCancel {
    background-color: rgba(255, 255, 255, 18);
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 40);
    border-radius: 17px;
    padding: 0px 20px;
}
QPushButton#customConfigCancel:hover {
    background-color: rgba(255, 255, 255, 30);
}
QPushButton#customConfigSave {
    background-color: #FFFFFF;
    color: #090E19;
    border: none;
    border-radius: 17px;
    padding: 0px 20px;
    font-weight: 600;
}
QPushButton#customConfigSave:hover {
    background-color: #E8E8E8;
}
)";

void configureLineEdit(CommonWidgets::CustomMenuLineEdit *edit)
{
    edit->setObjectName(QStringLiteral("customConfigName"));
    edit->setFont(FontManager::instance().getFont(12, QFont::Normal));
    edit->setStyleSheet(QStringLiteral(
        "QLineEdit { border-radius: 4px; background: rgba(255, 255, 255, 18);"
        " border: 1px solid rgba(255, 255, 255, 40); color: #FFFFFF; padding: 0 8px; }"
        "QLineEdit:focus { border-color: rgba(255, 255, 255, 110); }"));
    edit->setFrame(false);
    edit->setColorScheme(true);
    edit->setFixedHeight(qRound(34 * G_SCALE));
}

void configureTextEdit(CustomTextEditWidget *edit)
{
    edit->setObjectName(QStringLiteral("customConfigContent"));
    edit->setFont(FontManager::instance().getFont(12, QFont::Normal));
    edit->viewport()->setFont(FontManager::instance().getFont(12, QFont::Normal));
    edit->setStyleSheet(QStringLiteral(
        "QPlainTextEdit { border-radius: 4px; background: rgba(255, 255, 255, 18);"
        " border: 1px solid rgba(255, 255, 255, 40); color: #FFFFFF; padding: 6px;"
        " selection-background-color: #0055CD; }"
        "QPlainTextEdit:focus { border-color: rgba(255, 255, 255, 110); }"));
    edit->setTabChangesFocus(true);
    edit->setViewportHeight(96);
    edit->setFixedHeight(qRound(112 * G_SCALE));
}

QLabel *makeFieldLabel(QWidget *parent, const QString &text)
{
    auto *label = new QLabel(text, parent);
    label->setObjectName(QStringLiteral("customConfigLabel"));
    label->setFont(FontManager::instance().getFont(12, QFont::Normal));
    return label;
}

QLabel *makeErrorLabel(QWidget *parent)
{
    auto *label = new QLabel(parent);
    label->setObjectName(QStringLiteral("customConfigError"));
    label->setFont(FontManager::instance().getFont(11, QFont::Normal));
    label->setWordWrap(true);
    label->hide();
    return label;
}

bool isSupportedInput(const QString &content)
{
    const QString firstLine = content.section('\n', 0, 0).trimmed();
    if (firstLine.startsWith(QStringLiteral("vless://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("vmess://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("trojan://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("ss://"), Qt::CaseInsensitive)) {
        return true;
    }
    return content.startsWith(QLatin1Char('{')) || content.startsWith(QLatin1Char('['));
}

} // namespace

QString sanitizeConfigBaseName(const QString &name)
{
    QString base = name.trimmed();
    static const QRegularExpression knownSuffix(
        QStringLiteral("\\.(ovpn|conf|json|uri|txt|vless|vmess|trojan|ss)$"),
        QRegularExpression::CaseInsensitiveOption);
    for (int i = 0; i < 3 && base.contains(knownSuffix); ++i) {
        base.remove(knownSuffix);
    }
    base.replace(QRegularExpression(QStringLiteral("[\\\\/:*?\"<>|\\x00-\\x1f]")), QStringLiteral("_"));
    base.replace(QRegularExpression(QStringLiteral("\\s+")), QStringLiteral(" "));
    base.remove(QRegularExpression(QStringLiteral("^[.\\s]+")));
    base = base.left(kMaxNameLength).trimmed();
    if (base.isEmpty()) {
        base = QStringLiteral("custom-config");
    }
    return base;
}

QString deriveConfigBaseName(const QString &uriOrJson)
{
    const QString trimmed = uriOrJson.trimmed();
    if (trimmed.startsWith(QLatin1Char('{')) || trimmed.startsWith(QLatin1Char('['))) {
        return QStringLiteral("xray-config");
    }

    const QString firstLine = trimmed.section('\n', 0, 0).trimmed();
    const int schemeEnd = firstLine.indexOf(QStringLiteral("://"));
    const QString scheme = schemeEnd > 0 ? firstLine.left(schemeEnd).toLower() : QStringLiteral("xray");
    QString host;
    if (scheme == QLatin1String("vless") || scheme == QLatin1String("trojan")) {
        host = QUrl(firstLine).host();
    } else if (scheme == QLatin1String("ss")) {
        const int at = firstLine.indexOf(QLatin1Char('@'));
        if (at > 0) {
            QString after = firstLine.mid(at + 1);
            if (after.startsWith(QLatin1Char('['))) {
                const int close = after.indexOf(QLatin1Char(']'));
                if (close > 1) {
                    host = after.mid(1, close - 1);
                }
            } else {
                static const QRegularExpression hostEnd(QStringLiteral("[:/?#]"));
                const int colon = after.indexOf(hostEnd);
                host = colon > 0 ? after.left(colon) : after;
            }
        }
    }
    const QString base = host.isEmpty() ? (scheme + QStringLiteral("-config"))
                                        : (scheme + QStringLiteral("-") + host);
    return sanitizeConfigBaseName(base);
}

bool promptUri(QWidget *parent, UriInput *outInput)
{
    QDialog dialog(parent);
    dialog.setModal(true);
    dialog.setWindowFlags(Qt::Dialog | Qt::FramelessWindowHint);
    dialog.setAttribute(Qt::WA_TranslucentBackground);
    dialog.setWindowTitle(QObject::tr("Add Custom Config"));
    dialog.setStyleSheet(QString::fromLatin1(kDialogStyle));
    dialog.setWindowIcon(ImageResourcesSvg::instance().getIndependentPixmap("BADGE_BLACK_ICON")->getScaledIcon());

    auto *outer = new QVBoxLayout(&dialog);
    outer->setContentsMargins(0, 0, 0, 0);

    auto *card = new QFrame(&dialog);
    card->setObjectName(QStringLiteral("customConfigCard"));
    outer->addWidget(card);

    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(qRound(20 * G_SCALE), qRound(18 * G_SCALE),
                               qRound(20 * G_SCALE), qRound(18 * G_SCALE));
    layout->setSpacing(qRound(8 * G_SCALE));

    auto *titleRow = new QHBoxLayout();
    titleRow->setContentsMargins(0, 0, 0, 0);
    auto *title = new QLabel(QObject::tr("Add Custom Config"), card);
    title->setObjectName(QStringLiteral("customConfigTitle"));
    title->setFont(FontManager::instance().getFont(17, QFont::DemiBold));
    titleRow->addWidget(title);
    titleRow->addStretch(1);
    auto *closeButton = new QPushButton(QStringLiteral("✕"), card);
    closeButton->setObjectName(QStringLiteral("customConfigClose"));
    closeButton->setFixedSize(qRound(24 * G_SCALE), qRound(24 * G_SCALE));
    closeButton->setCursor(Qt::PointingHandCursor);
    closeButton->setFlat(true);
    closeButton->setFocusPolicy(Qt::NoFocus);
    titleRow->addWidget(closeButton);
    layout->addLayout(titleRow);

    auto *subtitle = new QLabel(QObject::tr("Paste a share URI or Xray JSON to add a custom configuration."), card);
    subtitle->setObjectName(QStringLiteral("customConfigSubtitle"));
    subtitle->setWordWrap(true);
    subtitle->setFont(FontManager::instance().getFont(12, QFont::Normal));
    layout->addWidget(subtitle);
    layout->addSpacing(qRound(2 * G_SCALE));

    layout->addWidget(makeFieldLabel(card, QObject::tr("Name (optional)")));
    auto *nameEdit = new CommonWidgets::CustomMenuLineEdit(card);
    configureLineEdit(nameEdit);
    nameEdit->setMaxLength(kMaxNameLength);
    nameEdit->setPlaceholderText(QObject::tr("e.g. Homelab"));
    layout->addWidget(nameEdit);

    layout->addWidget(makeFieldLabel(card, QObject::tr("URI or JSON")));
    auto *contentEdit = new CustomTextEditWidget(card);
    configureTextEdit(contentEdit);
    contentEdit->setPlaceholderText(QObject::tr("vless://, vmess://, trojan://, ss:// or Xray JSON"));
    layout->addWidget(contentEdit);

    auto *errorLabel = makeErrorLabel(card);
    layout->addWidget(errorLabel);

    auto *buttonRow = new QHBoxLayout();
    buttonRow->setContentsMargins(0, qRound(4 * G_SCALE), 0, 0);
    buttonRow->setSpacing(qRound(10 * G_SCALE));
    buttonRow->addStretch(1);

    auto *cancelButton = new QPushButton(QObject::tr("Cancel"), card);
    cancelButton->setObjectName(QStringLiteral("customConfigCancel"));
    cancelButton->setFont(FontManager::instance().getFont(13, QFont::Normal));
    cancelButton->setFixedHeight(qRound(34 * G_SCALE));
    cancelButton->setMinimumWidth(qRound(84 * G_SCALE));
    cancelButton->setCursor(Qt::PointingHandCursor);
    buttonRow->addWidget(cancelButton);

    auto *acceptButton = new QPushButton(QObject::tr("Save"), card);
    acceptButton->setObjectName(QStringLiteral("customConfigSave"));
    acceptButton->setFont(FontManager::instance().getFont(13, QFont::DemiBold));
    acceptButton->setFixedHeight(qRound(34 * G_SCALE));
    acceptButton->setMinimumWidth(qRound(84 * G_SCALE));
    acceptButton->setCursor(Qt::PointingHandCursor);
    acceptButton->setDefault(true);
    buttonRow->addWidget(acceptButton);
    layout->addLayout(buttonRow);

    QObject::connect(closeButton, &QPushButton::clicked, &dialog, &QDialog::reject);
    QObject::connect(cancelButton, &QPushButton::clicked, &dialog, &QDialog::reject);
    QObject::connect(nameEdit, &QLineEdit::returnPressed, acceptButton, &QPushButton::click);

    const auto showError = [&dialog, errorLabel](const QString &message) {
        errorLabel->setText(message);
        errorLabel->show();
        dialog.adjustSize();
    };

    const auto tryAccept = [&dialog, nameEdit, contentEdit, outInput, showError]() {
        const QString content = contentEdit->toPlainText().trimmed();
        if (content.isEmpty()) {
            showError(QObject::tr("Paste a vless://, vmess://, trojan:// or ss:// URI, or an Xray JSON config."));
            contentEdit->setFocus();
            return;
        }
        if (!isSupportedInput(content)) {
            showError(QObject::tr("Unsupported config. Use a vless://, vmess://, trojan:// or ss:// URI, or Xray JSON."));
            contentEdit->setFocus();
            return;
        }
        if (content.toUtf8().size() > 512 * 1024) {
            showError(QObject::tr("Config is too large (maximum 512 KB)."));
            contentEdit->setFocus();
            return;
        }
        if (outInput != nullptr) {
            outInput->name = nameEdit->text().trimmed();
            outInput->content = content;
        }
        dialog.accept();
    };
    QObject::connect(acceptButton, &QPushButton::clicked, &dialog, tryAccept);
    QObject::connect(contentEdit, &QPlainTextEdit::textChanged, &dialog, [&dialog, errorLabel]() {
        if (errorLabel->isVisible()) {
            errorLabel->hide();
            dialog.adjustSize();
        }
    });

    dialog.setFixedWidth(qRound(430 * G_SCALE));
    dialog.adjustSize();
    if (parent) {
        const QPoint center = parent->mapToGlobal(parent->rect().center());
        const QRect screen = DpiScaleManager::instance().curScreenGeometry();
        const int x = qBound(screen.left() + qRound(10 * G_SCALE),
                             center.x() - dialog.width() / 2,
                             screen.right() - dialog.width() - qRound(10 * G_SCALE));
        const int y = qBound(screen.top() + qRound(10 * G_SCALE),
                             center.y() - dialog.height() / 2,
                             screen.bottom() - dialog.height() - qRound(10 * G_SCALE));
        dialog.move(x, y);
    }

    contentEdit->setFocus();
    return dialog.exec() == QDialog::Accepted && outInput != nullptr;
}

} // namespace CustomConfigDialogs
