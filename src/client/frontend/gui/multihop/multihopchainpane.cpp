#include "multihopchainpane.h"

#include <QAbstractItemModel>
#include <QAction>
#include <QSignalBlocker>
#include <QEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QKeyEvent>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPropertyAnimation>
#include <QPushButton>
#include <QEasingCurve>
#include <QSet>
#include <QSizePolicy>
#include <QVBoxLayout>
#include <QTimer>
#include <functional>

#include "backend/backend.h"
#include "commongraphics/commongraphics.h"
#include "commonwidgets/combomenuwidget.h"
#include "dpiscalemanager.h"
#include "graphicresources/fontmanager.h"
#include "graphicresources/imageresourcessvg.h"
#include "graphicresources/independentpixmap.h"
#include "locations/locationsmodel_manager.h"
#include "locations/locationsmodel_roles.h"
#include "locations/model/proxymodels/sortedlocations_proxymodel.h"
#include "locations/view/locationsview.h"
#include "types/protocol.h"

namespace {

const char *kPaneStyle = R"(
QDialog#multiHopChainPane {
    background: transparent;
}
QFrame#multiHopCard {
    background-color: #090E19;
    border: 1px solid rgba(255, 255, 255, 38);
    border-radius: 10px;
}
QFrame#multiHopSurface {
    background: transparent;
    border: none;
    border-radius: 0;
}
QLabel#multiHopTitle {
    color: #FFFFFF;
}
QLabel#multiHopSubtitle {
    color: rgba(255, 255, 255, 150);
}
QLabel#multiHopFieldLabel {
    color: rgba(255, 255, 255, 185);
}
QLabel#multiHopSummary {
    color: rgba(255, 255, 255, 160);
}
QLabel#multiHopSummary[invalid="true"] {
    color: #FF6B6B;
}
QLabel#multiHopWarning {
    color: #FEBC2E;
}
QLabel#multiHopError {
    color: #FF6B6B;
}
QPushButton#multiHopClose {
    background: transparent;
    color: rgba(255, 255, 255, 160);
    border: none;
    font-size: 18px;
    padding: 0;
}
QPushButton#multiHopClose:hover {
    color: #FFFFFF;
}
QPushButton#multiHopCancel {
    background-color: rgba(255, 255, 255, 18);
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 40);
    border-radius: 4px;
    padding: 6px 16px;
}
QPushButton#multiHopCancel:hover {
    background-color: rgba(255, 255, 255, 30);
}
QPushButton#multiHopApply {
    background-color: #FFFFFF;
    color: #090E19;
    border: none;
    border-radius: 17px;
    padding: 0px 20px;
}
QPushButton#multiHopApply:hover {
    background-color: #E8E8E8;
}
QPushButton#multiHopApply:disabled {
    background-color: rgba(255, 255, 255, 24);
    color: rgba(255, 255, 255, 90);
}
QPushButton#multiHopPicker {
    background-color: rgba(255, 255, 255, 18);
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 40);
    border-radius: 4px;
    padding: 0px 26px 0px 8px;
    text-align: left;
}
QPushButton#multiHopPicker:hover {
    border-color: rgba(255, 255, 255, 85);
}
QPushButton#multiHopPicker:disabled {
    color: rgba(255, 255, 255, 80);
    background-color: rgba(255, 255, 255, 8);
    border-color: rgba(255, 255, 255, 20);
}
QPushButton#multiHopPicker::menu-indicator {
    image: url(:/svg/preferences/CNTXT_MENU_ICON.svg);
    width: 14px;
    height: 14px;
    subcontrol-position: right center;
    subcontrol-origin: padding;
    right: 6px;
}
)";

class MultiHopGapRow : public QWidget
{
public:
    explicit MultiHopGapRow(QWidget *parent = nullptr) : QWidget(parent)
    {
        setAttribute(Qt::WA_TransparentForMouseEvents);
        setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    }

    QSize sizeHint() const override
    {
        return QSize(0, qRound(24 * G_SCALE));
    }
};

class MultiHopPickerButton : public QPushButton
{
public:
    explicit MultiHopPickerButton(QWidget *parent = nullptr) : QPushButton(parent)
    {
        setCursor(Qt::PointingHandCursor);
        setFocusPolicy(Qt::NoFocus);
        setAttribute(Qt::WA_Hover, true);
    }

    void setSelection(const QString &prefix, const QString &name, const QString &fullText)
    {
        prefix_ = prefix;
        name_ = name;
        fullText_ = fullText;
        update();
    }

protected:
    void paintEvent(QPaintEvent *event) override
    {
        Q_UNUSED(event);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);

        const bool enabled = isEnabled();
        const bool hovered = enabled && underMouse();
        QSharedPointer<IndependentPixmap> arrow =
            ImageResourcesSvg::instance().getIndependentPixmap("preferences/CNTXT_MENU_ICON");
        const int arrowWidth = arrow ? arrow->width() : 0;
        const int leftPad = qRound(2 * G_SCALE);
        const int rightPad = arrowWidth + qRound(6 * G_SCALE);
        const QRect content(leftPad, 0, qMax(0, width() - leftPad - rightPad), height());

        const QFont prefixFont = FontManager::instance().getFont(10, QFont::Normal);
        const QFont nameFont = FontManager::instance().getFont(12, QFont::Normal);
        const QFontMetrics prefixMetrics(prefixFont);
        const QFontMetrics nameMetrics(nameFont);

        if (prefix_.isEmpty() && name_.isEmpty()) {
            painter.setFont(nameFont);
            painter.setPen(QColor(255, 255, 255, !enabled ? 85 : (hovered ? 255 : 190)));
            const QString elided = nameMetrics.elidedText(fullText_, Qt::ElideRight, content.width());
            painter.drawText(content, Qt::AlignVCenter | Qt::AlignLeft, elided);
        } else {
            const int availableWidth = content.width();
            const QString prefix = prefixMetrics.elidedText(prefix_, Qt::ElideRight, availableWidth);
            const QString name = nameMetrics.elidedText(name_, Qt::ElideRight, availableWidth);
            const int prefixHeight = prefixMetrics.height();
            const int nameHeight = nameMetrics.height();
            const int gap = qRound(1 * G_SCALE);
            const int totalHeight = prefixHeight + gap + nameHeight;
            const int top = content.top() + qMax(0, (content.height() - totalHeight) / 2);

            painter.setFont(prefixFont);
            painter.setPen(QColor(255, 255, 255, !enabled ? 65 : (hovered ? 180 : 115)));
            painter.drawText(QRect(content.left(), top, availableWidth, prefixHeight),
                             Qt::AlignVCenter | Qt::AlignLeft, prefix);

            painter.setFont(nameFont);
            painter.setPen(QColor(255, 255, 255, !enabled ? 85 : (hovered ? 255 : 195)));
            painter.drawText(QRect(content.left(), top + prefixHeight + gap, availableWidth, nameHeight),
                             Qt::AlignVCenter | Qt::AlignLeft, name);
        }

        if (arrow) {
            painter.setOpacity(enabled ? (hovered ? OPACITY_FULL : OPACITY_SIXTY) : 0.3);
            arrow->draw(width() - qRound(2 * G_SCALE) - arrow->width(),
                        (height() - arrow->height()) / 2, &painter);
        }
    }

private:
    QString prefix_;
    QString name_;
    QString fullText_;
};

class MultiHopPickerTreeModel : public QAbstractItemModel
{
public:
    explicit MultiHopPickerTreeModel(QAbstractItemModel *base, QObject *parent = nullptr)
        : QAbstractItemModel(parent), base_(base)
    {
        connect(base_, &QAbstractItemModel::modelReset, this, [this]() { rebuild(); });
        connect(base_, &QAbstractItemModel::layoutChanged, this, [this]() { rebuild(); });
        connect(base_, &QAbstractItemModel::rowsInserted, this, [this]() { rebuild(); });
        connect(base_, &QAbstractItemModel::rowsRemoved, this, [this]() { rebuild(); });
        connect(base_, &QAbstractItemModel::dataChanged, this,
                [this](const QModelIndex &topLeft, const QModelIndex &bottomRight, const QVector<int> &roles) {
                    if (!topLeft.isValid() || !bottomRight.isValid()) {
                        return;
                    }
                    if (!topLeft.parent().isValid()) {
                        const QModelIndex left = index(topLeft.row() + 1, 0);
                        const QModelIndex right = index(bottomRight.row() + 1, 0);
                        if (left.isValid() && right.isValid()) {
                            emit dataChanged(left, right, roles);
                        }
                    } else {
                        for (Node *top : std::as_const(top_)) {
                            if (top->none || top->base != topLeft.parent()) {
                                continue;
                            }
                            const QModelIndex parentIndex = index(top->row, 0);
                            const QModelIndex left = index(topLeft.row(), 0, parentIndex);
                            const QModelIndex right = index(bottomRight.row(), 0, parentIndex);
                            if (left.isValid() && right.isValid()) {
                                emit dataChanged(left, right, roles);
                            }
                            break;
                        }
                    }
                });
        rebuild();
    }

    ~MultiHopPickerTreeModel() override
    {
        clearNodes();
    }

    QModelIndex index(int row, int column, const QModelIndex &parent = QModelIndex()) const override
    {
        if (row < 0 || column != 0) {
            return QModelIndex();
        }
        if (!parent.isValid()) {
            if (row >= top_.size()) {
                return QModelIndex();
            }
            return createIndex(row, column, top_.at(row));
        }
        Node *node = static_cast<Node *>(parent.internalPointer());
        if (!node || row >= node->children.size()) {
            return QModelIndex();
        }
        return createIndex(row, column, node->children.at(row));
    }

    QModelIndex parent(const QModelIndex &index) const override
    {
        if (!index.isValid()) {
            return QModelIndex();
        }
        Node *node = static_cast<Node *>(index.internalPointer());
        if (node && node->parent) {
            return createIndex(node->parent->row, 0, node->parent);
        }
        return QModelIndex();
    }

    int rowCount(const QModelIndex &parent = QModelIndex()) const override
    {
        if (!parent.isValid()) {
            return top_.size();
        }
        Node *node = static_cast<Node *>(parent.internalPointer());
        return node ? node->children.size() : 0;
    }

    int columnCount(const QModelIndex &parent = QModelIndex()) const override
    {
        Q_UNUSED(parent);
        return 1;
    }

    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override
    {
        if (!index.isValid()) {
            return QVariant();
        }
        Node *node = static_cast<Node *>(index.internalPointer());
        if (!node) {
            return QVariant();
        }
        if (node->none) {
            switch (role) {
                case Qt::DisplayRole:
                case gui_locations::kName:
                case gui_locations::kShortName:
                    return QStringLiteral("–");
                case gui_locations::kLocationId: {
                    QVariant stored;
                    stored.setValue(LocationID::createNoneLocationId());
                    return stored;
                }
                case gui_locations::kIsTopLevelLocation:
                    return true;
                case gui_locations::kCountryCode:
                    return QStringLiteral("noflag");
                case gui_locations::kIsDisabled:
                case gui_locations::kIsShowAsPremium:
                case gui_locations::kIs10Gbps:
                case gui_locations::kIsFavorite:
                    return false;
                case gui_locations::kPingTime:
                    return -1;
                case gui_locations::kLoad:
                    return 0;
                default:
                    return QVariant();
            }
        }
        if (role == Qt::DisplayRole || role == gui_locations::kName ||
            role == gui_locations::kShortName) {
            const LocationID lid = qvariant_cast<LocationID>(node->base.data(gui_locations::kLocationId));
            if (lid.isCustomConfigsLocation() && lid.isTopLevelLocation()) {
                return QObject::tr("Custom");
            }
        }
        return node->base.data(role);
    }

    Qt::ItemFlags flags(const QModelIndex &index) const override
    {
        if (!index.isValid()) {
            return Qt::NoItemFlags;
        }
        Node *node = static_cast<Node *>(index.internalPointer());
        if (node && node->none) {
            return Qt::ItemIsSelectable | Qt::ItemIsEnabled;
        }
        return node ? node->base.flags() : Qt::NoItemFlags;
    }

private:
    struct Node {
        bool none = false;
        QPersistentModelIndex base;
        Node *parent = nullptr;
        QVector<Node *> children;
        int row = 0;
    };

    void rebuild()
    {
        beginResetModel();
        clearNodes();
        auto *none = new Node();
        none->none = true;
        none->row = 0;
        top_.append(none);
        for (int i = 0; i < base_->rowCount(); ++i) {
            const QModelIndex baseTop = base_->index(i, 0);
            if (!baseTop.isValid()) {
                continue;
            }
            auto *top = new Node();
            top->base = baseTop;
            top->row = top_.size();
            for (int j = 0; j < base_->rowCount(baseTop); ++j) {
                const QModelIndex baseChild = base_->index(j, 0, baseTop);
                if (!baseChild.isValid()) {
                    continue;
                }
                auto *child = new Node();
                child->base = baseChild;
                child->parent = top;
                child->row = j;
                top->children.append(child);
            }
            top_.append(top);
        }
        endResetModel();
    }

    void clearNode(Node *node)
    {
        if (!node) {
            return;
        }
        for (Node *child : node->children) {
            delete child;
        }
        delete node;
    }

    void clearNodes()
    {
        for (Node *node : top_) {
            clearNode(node);
        }
        top_.clear();
    }

    QAbstractItemModel *base_;
    QVector<Node *> top_;
};

class MultiHopLocationPicker : public QWidget
{
public:
    explicit MultiHopLocationPicker(Backend *backend, QWidget *parent)
        : QWidget(parent, Qt::Popup | Qt::FramelessWindowHint | Qt::NoDropShadowWindowHint),
          backend_(backend)
    {
        setAttribute(Qt::WA_TranslucentBackground, true);
        setFocusPolicy(Qt::StrongFocus);

        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(qRound(1 * G_SCALE), qRound(1 * G_SCALE),
                                   qRound(1 * G_SCALE), qRound(1 * G_SCALE));
        layout->setSpacing(0);

        auto *header = new QWidget(this);
        header->setFixedHeight(qRound(44 * G_SCALE));
        auto *headerLayout = new QHBoxLayout(header);
        headerLayout->setContentsMargins(qRound(14 * G_SCALE), 0, qRound(8 * G_SCALE), 0);

        auto *title = new QLabel(tr("Select location"), header);
        title->setFont(FontManager::instance().getFont(14, QFont::DemiBold));
        title->setStyleSheet(QStringLiteral("color: white; background: transparent;"));
        headerLayout->addWidget(title);
        headerLayout->addStretch(1);

        closeButton_ = new QPushButton(QStringLiteral("✕"), header);
        closeButton_->setFixedSize(qRound(28 * G_SCALE), qRound(28 * G_SCALE));
        closeButton_->setCursor(Qt::PointingHandCursor);
        closeButton_->setFocusPolicy(Qt::NoFocus);
        closeButton_->setStyleSheet(QStringLiteral(
            "QPushButton { background: transparent; border: none; color: rgba(255,255,255,160); font-size: 16px; }"
            "QPushButton:hover { color: white; }"));
        connect(closeButton_, &QPushButton::clicked, this, &QWidget::hide);
        headerLayout->addWidget(closeButton_);
        layout->addWidget(header);

        proxyModel_ = new gui_locations::SortedLocationsProxyModel(this);
        proxyModel_->setSourceModel(backend_->locationsModelManager()->locationsModel());
        proxyModel_->setIncludeCustomConfigs(true);
        proxyModel_->setExcludeSpecialRows(true);
        proxyModel_->sort(0);

        pickerModel_ = new MultiHopPickerTreeModel(proxyModel_, this);
        view_ = new gui_locations::LocationsView(this, pickerModel_);
        view_->setShowLocationLoad(backend_->getPreferences()->isShowLocationLoad());
        connect(view_, &gui_locations::LocationsView::selected, this, [this](const LocationID &lid) {
            chooseLocation(lid);
        });
        layout->addWidget(view_, 1);
    }

    void openFor(QWidget *anchorWindow, std::function<void(const LocationID &, bool)> cb)
    {
        callback_ = std::move(cb);
        if (anchorWindow) {
            const QRect screen = DpiScaleManager::instance().curScreenGeometry();
            const int width = qRound(350 * G_SCALE);
            const int height = qMin(qRound(620 * G_SCALE),
                                    qMax(qRound(320 * G_SCALE), screen.height() - qRound(40 * G_SCALE)));
            const QPoint topLeft = anchorWindow->mapToGlobal(QPoint(0, 0));
            int x = topLeft.x() + anchorWindow->width() + qRound(8 * G_SCALE);
            if (x + width > screen.right()) {
                x = topLeft.x() - width - qRound(8 * G_SCALE);
            }
            int y = topLeft.y();
            if (y + height > screen.bottom()) {
                y = qMax(screen.top(), screen.bottom() - height);
            }
            resize(width, height);
            move(x, y);
        }
        view_->scrollToTop();
        show();
        raise();
        setFocus();
    }

protected:
    void paintEvent(QPaintEvent *event) override
    {
        Q_UNUSED(event);
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        QPainterPath path;
        path.addRoundedRect(QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5),
                            8 * G_SCALE, 8 * G_SCALE);
        painter.fillPath(path, FontManager::instance().getMidnightColor());
        painter.setPen(QPen(QColor(255, 255, 255, 40), 1));
        painter.drawPath(path);
    }

    void keyPressEvent(QKeyEvent *event) override
    {
        if (event->key() == Qt::Key_Escape) {
            hide();
            return;
        }
        QWidget::keyPressEvent(event);
    }

    void hideEvent(QHideEvent *event) override
    {
        QWidget::hideEvent(event);
        if (callback_) {
            auto cb = callback_;
            callback_ = nullptr;
            cb(LocationID(), true);
        }
    }

private:
    void chooseLocation(const LocationID &lid)
    {
        auto cb = callback_;
        callback_ = nullptr;
        const LocationID selected = lid.isNoneLocation() ? LocationID() : lid;
        hide();
        if (cb) {
            cb(selected, false);
        }
    }

    Backend *backend_;
    QPushButton *closeButton_ = nullptr;
    gui_locations::SortedLocationsProxyModel *proxyModel_ = nullptr;
    MultiHopPickerTreeModel *pickerModel_ = nullptr;
    gui_locations::LocationsView *view_ = nullptr;
    std::function<void(const LocationID &, bool)> callback_;
};

} // namespace

MultiHopProtocolDropdown::MultiHopProtocolDropdown(QWidget *parent) : QPushButton(parent)
{
    setCursor(Qt::PointingHandCursor);
    setFocusPolicy(Qt::NoFocus);
    setAttribute(Qt::WA_Hover, true);
    setFlat(true);
    setStyleSheet(QStringLiteral("QPushButton { background: transparent; border: none; }"));

    menu_ = new CommonWidgets::ComboMenuWidget();
    connect(menu_, &CommonWidgets::ComboMenuWidget::itemClicked, this, &MultiHopProtocolDropdown::onItemClicked);
    connect(menu_, &CommonWidgets::ComboMenuWidget::sizeChanged, this, [this](int width, int height) {
        if (menu_) {
            menu_->resize(width, height);
        }
    });
    connect(this, &QPushButton::clicked, this, &MultiHopProtocolDropdown::showMenu);
}

MultiHopProtocolDropdown::~MultiHopProtocolDropdown()
{
    delete menu_;
    menu_ = nullptr;
}

void MultiHopProtocolDropdown::addItem(const QString &text, const QVariant &data)
{
    items_.push_back(qMakePair(text, data));
    if (currentIndex_ < 0) {
        currentIndex_ = 0;
    }
    update();
}

QVariant MultiHopProtocolDropdown::currentData() const
{
    if (currentIndex_ < 0 || currentIndex_ >= items_.size()) {
        return QVariant();
    }
    return items_.at(currentIndex_).second;
}

int MultiHopProtocolDropdown::findData(const QVariant &data) const
{
    for (int i = 0; i < items_.size(); ++i) {
        if (items_.at(i).second == data) {
            return i;
        }
    }
    return -1;
}

void MultiHopProtocolDropdown::setCurrentIndex(int index)
{
    if (index < 0 || index >= items_.size() || index == currentIndex_) {
        return;
    }
    currentIndex_ = index;
    update();
    emit currentIndexChanged(index);
}

void MultiHopProtocolDropdown::setForcedText(const QString &text)
{
    if (forcedText_ == text) {
        return;
    }
    forcedText_ = text;
    update();
}

void MultiHopProtocolDropdown::paintEvent(QPaintEvent *event)
{
    Q_UNUSED(event);
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);

    const bool forced = !forcedText_.isEmpty();
    const double opacity = forced ? OPACITY_SEVENTY
                                  : (!isEnabled() ? 0.35 : (hover_ ? OPACITY_FULL : OPACITY_SIXTY));
    painter.setOpacity(opacity);
    painter.setPen(Qt::white);
    painter.setFont(font());

    QSharedPointer<IndependentPixmap> arrow =
        ImageResourcesSvg::instance().getIndependentPixmap("preferences/CNTXT_MENU_ICON");
    const int arrowWidth = (!forced && arrow) ? arrow->width() : 0;
    const int availableWidth = qMax(0, width() - arrowWidth - qRound((forced ? 2 : 8) * G_SCALE));
    QString text = forcedText_;
    if (text.isEmpty() && currentIndex_ >= 0 && currentIndex_ < items_.size()) {
        text = items_.at(currentIndex_).first;
    }
    const QString elided = fontMetrics().elidedText(text, Qt::ElideRight, availableWidth);
    painter.drawText(rect().adjusted(2 * G_SCALE, 0, -(arrowWidth + 4 * G_SCALE), 0),
                     Qt::AlignVCenter | Qt::AlignLeft, elided);

    if (arrow && !forced) {
        arrow->draw(width() - arrow->width(), (height() - arrow->height()) / 2, &painter);
    }
}

void MultiHopProtocolDropdown::enterEvent(QEnterEvent *event)
{
    QPushButton::enterEvent(event);
    hover_ = true;
    update();
}

void MultiHopProtocolDropdown::leaveEvent(QEvent *event)
{
    QPushButton::leaveEvent(event);
    hover_ = false;
    update();
}

void MultiHopProtocolDropdown::showMenu()
{
    if (!isEnabled() || !menu_ || items_.isEmpty()) {
        return;
    }

    menu_->clearItems();
    menu_->setMaxItemsShowing(8);
    for (const auto &item : std::as_const(items_)) {
        menu_->addItem(item.first, item.second);
    }
    menu_->updateScaling();
    if (currentIndex_ >= 0) {
        menu_->activateItem(currentIndex_);
    }

    const QSize menuSize = menu_->size();
    QPoint pos = mapToGlobal(QPoint(width() - menuSize.width(), height() + 2 * G_SCALE));
    const QRect screenGeometry = DpiScaleManager::instance().curScreenGeometry();
    if (pos.y() + menuSize.height() > screenGeometry.bottom()) {
        pos.setY(mapToGlobal(QPoint(0, 0)).y() - menuSize.height() - 2 * G_SCALE);
    }
    menu_->move(pos);
    menu_->show();
    menu_->raise();
    menu_->setFocus();
}

void MultiHopProtocolDropdown::onItemClicked(const QString &text, const QVariant &data)
{
    Q_UNUSED(text);
    const int index = findData(data);
    setCurrentIndex(index);
    if (menu_) {
        menu_->hide();
    }
}

MultiHopChainPane::MultiHopChainPane(Backend *backend, QWidget *parent, bool embedded)
    : QDialog(parent),
      backend_(backend),
      embedded_(embedded),
      entry_(nullptr),
      buffer1_(nullptr),
      buffer2_(nullptr),
      exit_(nullptr),
      entryProtocol_(nullptr),
      buffer1Protocol_(nullptr),
      buffer2Protocol_(nullptr),
      exitProtocol_(nullptr),
      summary_(nullptr),
      warning_(nullptr),
      error_(nullptr),
      apply_(nullptr)
{
    setObjectName(QStringLiteral("multiHopChainPane"));
    setWindowTitle(tr("Multi-hop chain"));
    if (embedded_) {
        setWindowFlags(Qt::Widget);
        setModal(false);
        setAttribute(Qt::WA_TranslucentBackground, false);
    } else {
        setWindowFlags(Qt::Dialog | Qt::FramelessWindowHint);
        setAttribute(Qt::WA_TranslucentBackground);
        setModal(true);
    }
    setStyleSheet(QString::fromLatin1(kPaneStyle));

    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);

    auto *card = new QFrame(this);
    card->setObjectName(embedded_ ? QStringLiteral("multiHopSurface") : QStringLiteral("multiHopCard"));
    outer->addWidget(card);

    auto *layout = new QVBoxLayout(card);
    const int leftMargin = embedded_ ? 16 : 20;
    const int rightMargin = embedded_ ? 25 : 20;
    layout->setContentsMargins(leftMargin * G_SCALE, (embedded_ ? 0 : 18) * G_SCALE,
                               rightMargin * G_SCALE, (embedded_ ? 8 : 18) * G_SCALE);
    layout->setSpacing((embedded_ ? 6 : 10) * G_SCALE);

    if (!embedded_) {
        auto *titleRow = new QHBoxLayout();
        auto *title = new QLabel(tr("Multi-hop chain"), card);
        title->setObjectName(QStringLiteral("multiHopTitle"));
        title->setFont(FontManager::instance().getFont(17, QFont::DemiBold));
        titleRow->addWidget(title);
        titleRow->addStretch(1);

        auto *closeButton = new QPushButton(QStringLiteral("✕"), card);
        closeButton->setObjectName(QStringLiteral("multiHopClose"));
        closeButton->setFixedSize(24 * G_SCALE, 24 * G_SCALE);
        closeButton->setCursor(Qt::PointingHandCursor);
        closeButton->setFlat(true);
        closeButton->setFocusPolicy(Qt::NoFocus);
        connect(closeButton, &QPushButton::clicked, this, &QDialog::reject);
        titleRow->addWidget(closeButton);
        layout->addLayout(titleRow);
    }

    if (!embedded_) {
        auto *subtitle = new QLabel(tr("Route traffic through an entry, optional buffers, and an exit."), card);
        subtitle->setObjectName(QStringLiteral("multiHopSubtitle"));
        subtitle->setWordWrap(true);
        subtitle->setFont(FontManager::instance().getFont(12, QFont::Normal));
        layout->addWidget(subtitle);
    }

    auto createPicker = [this, card]() {
        auto *picker = new MultiHopPickerButton(card);
        picker->setObjectName(QStringLiteral("multiHopPicker"));
        picker->setFixedHeight((embedded_ ? 40 : 38) * G_SCALE);
        picker->setMinimumWidth(0);
        picker->setCursor(Qt::PointingHandCursor);
        picker->setFocusPolicy(Qt::NoFocus);
        picker->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Fixed);
        picker->setProperty("optionIndex", -1);
        picker->setFont(FontManager::instance().getFont(embedded_ ? 12 : 13, QFont::Normal));
        picker->installEventFilter(this);
        connect(picker, &QPushButton::clicked, this, [this, picker]() {
            openLocationPicker(picker);
        });
        return picker;
    };
    entry_ = createPicker();
    buffer1_ = createPicker();
    buffer2_ = createPicker();
    exit_ = createPicker();

    auto createProtocolCombo = [this, card]() {
        auto *combo = new MultiHopProtocolDropdown(card);
        combo->setObjectName(QStringLiteral("multiHopProtocolCombo"));
        combo->setFixedHeight((embedded_ ? 28 : 30) * G_SCALE);
        combo->setFixedWidth(qRound((embedded_ ? 96 : 120) * G_SCALE));
        combo->setFont(FontManager::instance().getFont(12, QFont::Normal));
        combo->addItem(tr("Global"), -1);
        for (const types::Protocol &protocol : types::Protocol::supportedProtocols()) {
            combo->addItem(protocol.toLongString(), protocol.toInt());
        }
        combo->setProperty("protocolOverride", 0);
        connect(combo, &MultiHopProtocolDropdown::currentIndexChanged, this, [combo](int index) {
            combo->setProperty("protocolOverride", index);
        });
        return combo;
    };
    entryProtocol_ = createProtocolCombo();
    buffer1Protocol_ = createProtocolCombo();
    buffer2Protocol_ = createProtocolCombo();
    exitProtocol_ = createProtocolCombo();

    const int labelWidth = (embedded_ ? 44 : 62) * G_SCALE;
    const int labelSpacing = (embedded_ ? 4 : 14) * G_SCALE;
    const int fieldSpacing = (embedded_ ? 4 : 6) * G_SCALE;
    auto createRow = [&](const QString &labelText, QPushButton *picker, MultiHopProtocolDropdown *protocolCombo) {
        auto *row = new QWidget(card);
        auto *rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(labelSpacing);

        auto *label = new QLabel(labelText, row);
        label->setObjectName(QStringLiteral("multiHopFieldLabel"));
        label->setFont(FontManager::instance().getFont(12, QFont::Normal));
        label->setFixedWidth(labelWidth);
        label->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        label->setBuddy(picker);
        rowLayout->addWidget(label, 0, Qt::AlignVCenter);

        auto *field = new QWidget(row);
        auto *fieldLayout = new QHBoxLayout(field);
        fieldLayout->setContentsMargins(0, 0, 0, 0);
        fieldLayout->setSpacing(fieldSpacing);
        fieldLayout->addWidget(picker, 1, Qt::AlignVCenter);
        fieldLayout->addWidget(protocolCombo, 0, Qt::AlignVCenter);
        rowLayout->addWidget(field, 1);
        return row;
    };

    QWidget *entryRow = createRow(tr("Entry"), entry_, entryProtocol_);
    buffer1Row_ = createRow(tr("Buffer 1"), buffer1_, buffer1Protocol_);
    buffer2Row_ = createRow(tr("Buffer 2"), buffer2_, buffer2Protocol_);
    QWidget *exitRow = createRow(tr("Exit"), exit_, exitProtocol_);
    entryGap_ = new MultiHopGapRow(card);
    buffer1Gap_ = new MultiHopGapRow(card);
    buffer2Gap_ = new MultiHopGapRow(card);
    addBufferGap_ = new MultiHopGapRow(card);

    addBufferRow_ = new QWidget(card);
    auto *addLayout = new QHBoxLayout(addBufferRow_);
    addLayout->setContentsMargins(0, 0, 0, 0);
    addLayout->setSpacing(labelSpacing);
    auto *addLabelSpacer = new QWidget(addBufferRow_);
    addLabelSpacer->setFixedWidth(labelWidth);
    addLayout->addWidget(addLabelSpacer);

    addBufferButton_ = new QPushButton(tr("+ Add buffer"), addBufferRow_);
    addBufferButton_->setObjectName(QStringLiteral("multiHopAddBuffer"));
    addBufferButton_->setFixedHeight(qRound(24 * G_SCALE));
    addBufferButton_->setCursor(Qt::PointingHandCursor);
    addBufferButton_->setFocusPolicy(Qt::NoFocus);
    addBufferButton_->setFont(FontManager::instance().getFont(embedded_ ? 11 : 12, QFont::Normal));
    addBufferButton_->setStyleSheet(QStringLiteral(
        "QPushButton { background: transparent; color: rgba(255,255,255,140); border: none; text-align: left; padding: 0; }"
        "QPushButton:hover { color: white; }"));
    connect(addBufferButton_, &QPushButton::clicked, this, &MultiHopChainPane::onAddBufferClicked);
    addLayout->addWidget(addBufferButton_, 1, Qt::AlignVCenter);

    auto *rowsLayout = new QVBoxLayout();
    rowsLayout->setContentsMargins(0, (embedded_ ? 0 : 4) * G_SCALE, 0, 0);
    rowsLayout->setSpacing((embedded_ ? 0 : 8) * G_SCALE);
    rowsLayout->addWidget(entryRow);
    rowsLayout->addWidget(entryGap_);
    rowsLayout->addWidget(buffer1Row_);
    rowsLayout->addWidget(buffer1Gap_);
    rowsLayout->addWidget(buffer2Row_);
    rowsLayout->addWidget(buffer2Gap_);
    rowsLayout->addWidget(addBufferRow_);
    rowsLayout->addWidget(addBufferGap_);
    rowsLayout->addWidget(exitRow);
    layout->addLayout(rowsLayout);
    entryGap_->setMaximumHeight(0);
    entryGap_->hide();
    buffer1Gap_->setMaximumHeight(0);
    buffer1Gap_->hide();
    buffer2Gap_->setMaximumHeight(0);
    buffer2Gap_->hide();
    addBufferGap_->setMaximumHeight(0);
    addBufferGap_->hide();
    buffer1Row_->setMaximumHeight(0);
    buffer1Row_->hide();
    buffer2Row_->setMaximumHeight(0);
    buffer2Row_->hide();
    addBufferRow_->setMaximumHeight(addBufferRowHeight());

    summary_ = new QLabel(card);
    summary_->setObjectName(QStringLiteral("multiHopSummary"));
    summary_->setWordWrap(true);
    summary_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    summary_->setFont(FontManager::instance().getFont(12, QFont::Normal));
    layout->addWidget(summary_);

    warning_ = new QLabel(tr("Changes take effect the next time you connect."), card);
    warning_->setObjectName(QStringLiteral("multiHopWarning"));
    warning_->setWordWrap(true);
    warning_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    warning_->setFont(FontManager::instance().getFont(11, QFont::Normal));
    warning_->setVisible(backend_ != nullptr && !backend_->isDisconnected());
    layout->addWidget(warning_);

    error_ = new QLabel(card);
    error_->setObjectName(QStringLiteral("multiHopError"));
    error_->setWordWrap(true);
    error_->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    error_->setFont(FontManager::instance().getFont(11, QFont::Normal));
    error_->setVisible(false);
    layout->addWidget(error_);

    layout->addStretch(1);
    auto *buttons = new QHBoxLayout();
    buttons->setContentsMargins(0, (embedded_ ? 0 : 6) * G_SCALE, 0, 0);
    buttons->addStretch(1);
    if (!embedded_) {
        auto *cancel = new QPushButton(tr("Cancel"), card);
        cancel->setObjectName(QStringLiteral("multiHopCancel"));
        cancel->setFont(FontManager::instance().getFont(12, QFont::Medium));
        cancel->setCursor(Qt::PointingHandCursor);
        connect(cancel, &QPushButton::clicked, this, &QDialog::reject);
        buttons->addWidget(cancel);
    }

    apply_ = new QPushButton(tr("Apply"), card);
    apply_->setObjectName(QStringLiteral("multiHopApply"));
    apply_->setFont(FontManager::instance().getFont(13, QFont::DemiBold));
    apply_->setMinimumWidth(qRound(84 * G_SCALE));
    apply_->setFixedHeight(qRound(34 * G_SCALE));
    apply_->setCursor(Qt::PointingHandCursor);
    apply_->setDefault(true);
    connect(apply_, &QPushButton::clicked, this, &MultiHopChainPane::onApply);
    buttons->addWidget(apply_);
    layout->addLayout(buttons);

    rebuildOptions();
    applyChainToUi(backend_ ? backend_->multiHopChain() : QVector<LocationID>(),
                   backend_ ? backend_->multiHopProtocols() : QVector<int>());
    updateEnabledState();
    updateSummary();

    if (backend_ && backend_->locationsModelManager()) {
        if (QAbstractItemModel *model = backend_->locationsModelManager()->locationsModel()) {
            connect(model, &QAbstractItemModel::rowsInserted, this, [this]() { refreshLocations(); });
            connect(model, &QAbstractItemModel::rowsRemoved, this, [this]() { refreshLocations(); });
            connect(model, &QAbstractItemModel::modelReset, this, [this]() { refreshLocations(); });
            connect(model, &QAbstractItemModel::dataChanged, this,
                    [this](const QModelIndex &, const QModelIndex &, const QVector<int> &roles) {
                const bool relevant = roles.isEmpty()
                    || roles.contains(Qt::DisplayRole)
                    || roles.contains(gui_locations::kName)
                    || roles.contains(gui_locations::kShortName)
                    || roles.contains(gui_locations::kNick)
                    || roles.contains(gui_locations::kDisplayNickname)
                    || roles.contains(gui_locations::kIsDisabled)
                    || roles.contains(gui_locations::kCustomConfigProtocol)
                    || roles.contains(gui_locations::kCustomConfigType)
                    || roles.contains(gui_locations::kIsCustomConfigCorrect);
                if (relevant) {
                    refreshLocations();
                }
            });
        }
    }

    if (!embedded_) {
        setFixedWidth(qRound(440 * G_SCALE));
        adjustSize();
    }
}

MultiHopChainPane::~MultiHopChainPane()
{
    if (locationPicker_) {
        delete locationPicker_;
    }
}

void MultiHopChainPane::refreshLocations()
{
    const bool hadOptions = options_.size() >= 2;
    QVector<LocationID> uiChain;
    QVector<int> uiProtocols;
    QString uiError;
    const bool preserveUi = hadOptions && buildChain(uiChain, uiProtocols, uiError);

    rebuildOptions();
    showError(QString());

    if (preserveUi) {
        applyChainToUi(uiChain, uiProtocols);
    } else {
        applyChainToUi(backend_ ? backend_->multiHopChain() : QVector<LocationID>(),
                       backend_ ? backend_->multiHopProtocols() : QVector<int>());
    }

    updateEnabledState();
    updateSummary();
    refreshMenuAvailability();
}

void MultiHopChainPane::rebuildOptions()
{
    options_.clear();
    if (!backend_ || !backend_->locationsModelManager()) {
        return;
    }

    QAbstractItemModel *model = backend_->locationsModelManager()->locationsModel();
    if (!model) {
        return;
    }

    QSet<QString> seen;
    const std::function<void(const QModelIndex &, QStringList)> walk = [&](const QModelIndex &parent, QStringList path) {
        const int rows = model->rowCount(parent);
        for (int row = 0; row < rows; ++row) {
            const QModelIndex idx = model->index(row, 0, parent);
            const LocationID lid = idx.data(gui_locations::kLocationId).value<LocationID>();
            QString name = idx.data(gui_locations::kName).toString();
            if (lid.isCustomConfigsLocation() && !lid.isTopLevelLocation()) {
                const QString displayName = idx.data(Qt::DisplayRole).toString();
                if (!displayName.isEmpty()) {
                    name = displayName;
                }
            }
            if (name.isEmpty()) {
                name = idx.data(Qt::DisplayRole).toString();
            }

            QStringList nextPath = path;
            if (!name.isEmpty()) {
                const QString nick = idx.data(gui_locations::kNick).toString();
                QString part = name;
                if (!nick.isEmpty() && nick.compare(name, Qt::CaseInsensitive) != 0) {
                    part += QStringLiteral(" - ") + nick;
                }
                nextPath.append(part);
            }

            if (!idx.data(gui_locations::kIsTopLevelLocation).toBool() && lid.isValid() && !name.isEmpty()) {
                const bool disabled = idx.data(gui_locations::kIsDisabled).toBool();
                const bool customInvalid = lid.isCustomConfigsLocation() &&
                                           !idx.data(gui_locations::kIsCustomConfigCorrect).toBool();
                if (!disabled && !customInvalid) {
                    const QString key = lid.getHashString();
                    if (!seen.contains(key)) {
                        seen.insert(key);
                        const QString fullName = nextPath.join(QStringLiteral(" - "));
                        const QString country = nextPath.size() >= 2 ? nextPath.first() : tr("Locations");
                        const QString shortName = nextPath.size() >= 2
                                                      ? nextPath.mid(1).join(QStringLiteral(" - "))
                                                      : nextPath.first();
                        QString customProtocolText;
                        if (lid.isCustomConfigsLocation()) {
                            const types::Protocol proto(idx.data(gui_locations::kCustomConfigProtocol).toInt());
                            if (proto.isValid()) {
                                customProtocolText = proto.toLongString();
                            } else {
                                const QString configType = idx.data(gui_locations::kCustomConfigType).toString();
                                if (configType == QLatin1String("xray")) {
                                    customProtocolText = types::Protocol(types::Protocol::XRAY).toLongString();
                                } else if (configType == QLatin1String("wg")) {
                                    customProtocolText = types::Protocol(types::Protocol::WIREGUARD).toLongString();
                                } else if (configType == QLatin1String("ovpn")) {
                                    customProtocolText = QStringLiteral("OpenVPN");
                                }
                            }
                        }
                        const QString prefix = lid.isCustomConfigsLocation() ? tr("Custom") : country;
                        options_.push_back({lid, fullName, prefix, shortName, customProtocolText});
                    }
                }
            }

            if (model->hasChildren(idx)) {
                walk(idx, nextPath);
            }
        }
    };
    walk(QModelIndex(), {});
}

void MultiHopChainPane::applyChainToUi(const QVector<LocationID> &chain, const QVector<int> &protocols)
{
    const bool enabled = chain.size() >= 2;

    setSelectedOptionIndex(entry_, -1);
    setSelectedOptionIndex(exit_, -1);
    setSelectedOptionIndex(buffer1_, -1);
    setSelectedOptionIndex(buffer2_, -1);
    setProtocolOverride(entry_, entryProtocol_, -1);
    setProtocolOverride(buffer1_, buffer1Protocol_, -1);
    setProtocolOverride(buffer2_, buffer2Protocol_, -1);
    setProtocolOverride(exit_, exitProtocol_, -1);

    bool stale = false;
    if (enabled) {
        const int ei = optionIndex(chain.first());
        const int xi = optionIndex(chain.last());
        if (ei >= 0) {
            setSelectedOptionIndex(entry_, ei);
        } else {
            stale = true;
        }
        if (xi >= 0) {
            setSelectedOptionIndex(exit_, xi);
        } else {
            stale = true;
        }
        if (chain.size() >= 3) {
            const int bi = optionIndex(chain.at(1));
            if (bi >= 0) {
                setSelectedOptionIndex(buffer1_, bi);
            } else {
                stale = true;
            }
        }
        if (chain.size() >= 4) {
            const int bi = optionIndex(chain.at(2));
            if (bi >= 0 && selectedOptionIndex(buffer1_) >= 0) {
                setSelectedOptionIndex(buffer2_, bi);
            } else {
                stale = true;
            }
        }
        setProtocolOverride(entry_, entryProtocol_, protocols.value(0, -1));
        setProtocolOverride(exit_, exitProtocol_, protocols.value(chain.size() - 1, -1));
        if (chain.size() >= 3) {
            setProtocolOverride(buffer1_, buffer1Protocol_, protocols.value(1, -1));
        }
        if (chain.size() >= 4) {
            setProtocolOverride(buffer2_, buffer2Protocol_, protocols.value(2, -1));
        }
    }

    if (stale) {
        showError(tr("Saved chain uses a location that is no longer available. Review and apply a new chain."));
    }
    setBufferRowsVisible(chain.size() >= 3, chain.size() >= 4, false);
    refreshMenuAvailability();
    updateProtocolPickers();
}

void MultiHopChainPane::onSelectionChanged()
{
    showError(QString());
    updateEnabledState();
    updateSummary();
    refreshMenuAvailability();
}

int MultiHopChainPane::bufferRowHeight() const
{
    return qRound((embedded_ ? 40 : 38) * G_SCALE);
}

int MultiHopChainPane::gapRowHeight() const
{
    return qRound(24 * G_SCALE);
}

int MultiHopChainPane::addBufferRowHeight() const
{
    return qRound(28 * G_SCALE);
}

void MultiHopChainPane::animateRow(QWidget *row, bool show, int targetHeight, bool animate,
                                   QPropertyAnimation *&anim)
{
    if (!row) {
        return;
    }
    if (anim) {
        anim->stop();
        delete anim;
        anim = nullptr;
    }

    const bool visible = row->isVisible();
    const int currentMax = row->maximumHeight();
    const int currentHeight = visible
        ? qBound(0, currentMax >= 10000 ? row->height() : currentMax, targetHeight)
        : 0;

    if (!animate) {
        row->setMaximumHeight(show ? targetHeight : 0);
        row->setVisible(show);
        return;
    }

    if (show) {
        if (visible && currentHeight >= targetHeight) {
            row->setMaximumHeight(targetHeight);
            return;
        }
        row->setVisible(true);
        row->setMaximumHeight(currentHeight);
        if (currentHeight == targetHeight) {
            return;
        }
        auto *animation = new QPropertyAnimation(row, "maximumHeight", row);
        animation->setDuration(180);
        animation->setEasingCurve(QEasingCurve::OutCubic);
        animation->setStartValue(currentHeight);
        animation->setEndValue(targetHeight);
        anim = animation;
        connect(animation, &QPropertyAnimation::finished, row, [row, targetHeight]() {
            row->setVisible(true);
            row->setMaximumHeight(targetHeight);
        });
        animation->start();
    } else {
        if (!visible || currentHeight == 0) {
            row->setMaximumHeight(0);
            row->setVisible(false);
            return;
        }
        row->setMaximumHeight(currentHeight);
        auto *animation = new QPropertyAnimation(row, "maximumHeight", row);
        animation->setDuration(160);
        animation->setEasingCurve(QEasingCurve::InCubic);
        animation->setStartValue(currentHeight);
        animation->setEndValue(0);
        anim = animation;
        connect(animation, &QPropertyAnimation::finished, row, [row]() {
            row->setVisible(false);
            row->setMaximumHeight(0);
        });
        animation->start();
    }
}

void MultiHopChainPane::setBufferRowsVisible(bool b1, bool b2, bool animate)
{
    buffer1Visible_ = b1;
    buffer2Visible_ = b2;
    const bool both = b1 && b2;
    const bool canAddBuffer = !both;
    animateRow(entryGap_, true, gapRowHeight(), animate, entryGapAnim_);
    animateRow(buffer1Row_, b1, bufferRowHeight(), animate, buffer1Anim_);
    animateRow(buffer1Gap_, b1, gapRowHeight(), animate, buffer1GapAnim_);
    animateRow(buffer2Row_, b2, bufferRowHeight(), animate, buffer2Anim_);
    animateRow(buffer2Gap_, b2, gapRowHeight(), animate, buffer2GapAnim_);
    animateRow(addBufferRow_, canAddBuffer, addBufferRowHeight(), animate, addBufferAnim_);
    animateRow(addBufferGap_, canAddBuffer, gapRowHeight(), animate, addBufferGapAnim_);
    if (addBufferButton_) {
        addBufferButton_->setEnabled(canAddBuffer);
    }
}

void MultiHopChainPane::onAddBufferClicked()
{
    QPushButton *picker = nullptr;
    bool b1 = buffer1Visible_;
    bool b2 = buffer2Visible_;
    if (!b1) {
        picker = buffer1_;
        setSelectedOptionIndex(buffer1_, -1);
        setProtocolOverride(buffer1_, buffer1Protocol_, -1);
        b1 = true;
    } else if (!b2) {
        picker = buffer2_;
        setSelectedOptionIndex(buffer2_, -1);
        setProtocolOverride(buffer2_, buffer2Protocol_, -1);
        b2 = true;
    } else {
        return;
    }

    pendingNewBufferPicker_ = picker;
    setBufferRowsVisible(b1, b2, true);
    onSelectionChanged();
    openLocationPicker(picker);
}

void MultiHopChainPane::removeNewBufferRow(QPushButton *picker)
{
    if (picker == buffer1_) {
        setSelectedOptionIndex(buffer1_, -1);
        setProtocolOverride(buffer1_, buffer1Protocol_, -1);
        setBufferRowsVisible(false, buffer2Visible_, true);
    } else if (picker == buffer2_) {
        setSelectedOptionIndex(buffer2_, -1);
        setProtocolOverride(buffer2_, buffer2Protocol_, -1);
        setBufferRowsVisible(buffer1Visible_, false, true);
    } else {
        return;
    }
    onSelectionChanged();
}

void MultiHopChainPane::onPickerTriggered(QPushButton *picker, int optionIndex)
{
    if (!picker) {
        return;
    }
    if (picker == buffer1_ && optionIndex < 0) {
        const int b2Index = selectedOptionIndex(buffer2_);
        if (b2Index >= 0) {
            const int b2ProtocolOverride = buffer2Protocol_->property("protocolOverride").toInt();
            setSelectedOptionIndex(buffer1_, b2Index);
            buffer1Protocol_->setProperty("protocolOverride", b2ProtocolOverride);
            setSelectedOptionIndex(buffer2_, -1);
            setProtocolOverride(buffer2_, buffer2Protocol_, -1);
            setBufferRowsVisible(true, false, true);
        } else {
            setSelectedOptionIndex(buffer1_, -1);
            setProtocolOverride(buffer1_, buffer1Protocol_, -1);
            setSelectedOptionIndex(buffer2_, -1);
            setProtocolOverride(buffer2_, buffer2Protocol_, -1);
            setBufferRowsVisible(false, false, true);
        }
        onSelectionChanged();
        return;
    }
    if (picker == buffer2_ && optionIndex < 0) {
        setSelectedOptionIndex(buffer2_, -1);
        setProtocolOverride(buffer2_, buffer2Protocol_, -1);
        setBufferRowsVisible(buffer1Visible_, false, true);
        onSelectionChanged();
        return;
    }
    setSelectedOptionIndex(picker, optionIndex);
    onSelectionChanged();
}

void MultiHopChainPane::openLocationPicker(QPushButton *picker)
{
    if (!picker || !picker->isEnabled() || !backend_) {
        return;
    }
    auto *popup = static_cast<MultiHopLocationPicker *>(locationPicker_.data());
    if (!popup) {
        popup = new MultiHopLocationPicker(backend_, window());
        locationPicker_ = popup;
    }
    popup->openFor(window(), [this, picker](const LocationID &lid, bool dismissed) {
        const bool isNewBuffer = pendingNewBufferPicker_ == picker;
        pendingNewBufferPicker_.clear();
        if (dismissed) {
            if (isNewBuffer) {
                removeNewBufferRow(picker);
            }
            return;
        }
        if (!lid.isValid()) {
            if (isNewBuffer) {
                removeNewBufferRow(picker);
            } else {
                onPickerTriggered(picker, -1);
            }
            return;
        }
        const int index = optionIndex(lid);
        if (index >= 0) {
            onPickerTriggered(picker, index);
        } else if (isNewBuffer) {
            removeNewBufferRow(picker);
        }
    });
}

int MultiHopChainPane::selectedOptionIndex(QPushButton *picker) const
{
    if (!picker) {
        return -1;
    }
    bool ok = false;
    const int index = picker->property("optionIndex").toInt(&ok);
    return ok ? index : -1;
}

void MultiHopChainPane::setSelectedOptionIndex(QPushButton *picker, int optionIndex)
{
    if (!picker) {
        return;
    }
    if (optionIndex < 0 || optionIndex >= options_.size()) {
        const QString none = QStringLiteral("–");
        picker->setProperty("optionIndex", -1);
        static_cast<MultiHopPickerButton *>(picker)->setSelection(QString(), QString(), none);
        return;
    }
    const LocationOption &option = options_[optionIndex];
    picker->setProperty("optionIndex", optionIndex);
    static_cast<MultiHopPickerButton *>(picker)->setSelection(option.country, option.shortName, option.displayName);
}

void MultiHopChainPane::updatePickerElide(QPushButton *picker)
{
    if (picker) {
        picker->update();
    }
}

bool MultiHopChainPane::eventFilter(QObject *object, QEvent *event)
{
    if (event->type() == QEvent::Resize) {
        if (object == entry_ || object == buffer1_ || object == buffer2_ || object == exit_) {
            updatePickerElide(static_cast<QPushButton *>(object));
        }
    }
    return QDialog::eventFilter(object, event);
}

int MultiHopChainPane::selectedProtocol(QPushButton *picker, MultiHopProtocolDropdown *protocolCombo) const
{
    if (!picker || !protocolCombo || protocolCombo->currentData().toInt() < 0) {
        return -1;
    }
    const int pickerIndex = selectedOptionIndex(picker);
    if (pickerIndex >= 0 && options_[pickerIndex].id.isCustomConfigsLocation()) {
        return -1;
    }
    return protocolCombo->currentData().toInt();
}

void MultiHopChainPane::setProtocolOverride(QPushButton *picker, MultiHopProtocolDropdown *protocolCombo, int protocol)
{
    Q_UNUSED(picker);
    if (!protocolCombo) {
        return;
    }
    const int index = protocolCombo->findData(protocol);
    protocolCombo->setProperty("protocolOverride", index >= 0 ? index : 0);
    const QSignalBlocker blocker(protocolCombo);
    protocolCombo->setCurrentIndex(index >= 0 ? index : 0);
}

void MultiHopChainPane::updateProtocolPickers()
{
    const std::pair<QPushButton *, MultiHopProtocolDropdown *> pairs[] = {
        {entry_, entryProtocol_},
        {buffer1_, buffer1Protocol_},
        {buffer2_, buffer2Protocol_},
        {exit_, exitProtocol_},
    };

    for (const auto &[picker, protocolCombo] : pairs) {
        if (!picker || !protocolCombo) {
            continue;
        }
        const int pickerIndex = selectedOptionIndex(picker);
        const bool isCustom = pickerIndex >= 0 && options_[pickerIndex].id.isCustomConfigsLocation();
        const QSignalBlocker blocker(protocolCombo);
        if (isCustom) {
            const QString actual = pickerIndex >= 0 ? options_[pickerIndex].customProtocolText : QString();
            protocolCombo->setForcedText(actual.isEmpty() ? tr("From config") : actual);
            protocolCombo->setEnabled(false);
        } else {
            protocolCombo->setForcedText(QString());
            const int savedIndex = protocolCombo->property("protocolOverride").toInt();
            protocolCombo->setCurrentIndex(savedIndex >= 0 && savedIndex < protocolCombo->count() ? savedIndex : 0);
            const bool hasLocation = pickerIndex >= 0;
            protocolCombo->setEnabled(picker->isEnabled() && hasLocation);
        }
    }
}

void MultiHopChainPane::refreshMenuAvailability()
{
    const QVector<QPushButton *> pickers = {entry_, buffer1_, buffer2_, exit_};
    QSet<int> used;
    for (QPushButton *picker : pickers) {
        const int index = selectedOptionIndex(picker);
        if (index >= 0) {
            used.insert(index);
        }
    }

    std::function<void(QMenu *, int)> updateMenu = [&](QMenu *menu, int ownIndex) {
        for (QAction *action : menu->actions()) {
            if (QMenu *sub = action->menu()) {
                updateMenu(sub, ownIndex);
                continue;
            }
            if (action->isSeparator()) {
                continue;
            }
            const QVariant data = action->data();
            if (!data.isValid()) {
                continue;
            }
            bool ok = false;
            const int optionIndex = data.toInt(&ok);
            if (!ok) {
                continue;
            }
            action->setCheckable(true);
            action->setChecked(optionIndex == ownIndex);
            action->setEnabled(optionIndex < 0 || optionIndex == ownIndex || !used.contains(optionIndex));
        }
    };

    for (QPushButton *picker : pickers) {
        if (QMenu *menu = picker->menu()) {
            updateMenu(menu, selectedOptionIndex(picker));
        }
    }
}

void MultiHopChainPane::updateEnabledState()
{
    entry_->setEnabled(true);
    buffer1_->setEnabled(true);
    buffer2_->setEnabled(true);
    exit_->setEnabled(true);
    updateProtocolPickers();
}

int MultiHopChainPane::optionIndex(const LocationID &id) const
{
    for (int i = 0; i < options_.size(); ++i) {
        if (options_[i].id == id) {
            return i;
        }
    }
    return -1;
}

void MultiHopChainPane::showError(const QString &error)
{
    const bool hadError = !error_->text().isEmpty();
    error_->setText(error);
    error_->setVisible(!error.isEmpty());
    if (!embedded_ && (hadError || !error.isEmpty())) {
        adjustSize();
    }
}

bool MultiHopChainPane::buildChain(QVector<LocationID> &chain, QVector<int> &protocols, QString &error) const
{
    chain.clear();
    protocols.clear();
    error.clear();

    auto selectedId = [&](QPushButton *picker) -> LocationID {
        const int index = selectedOptionIndex(picker);
        if (index >= 0 && index < options_.size()) {
            return options_[index].id;
        }
        return LocationID();
    };

    const LocationID entry = selectedId(entry_);
    const LocationID buffer1 = selectedId(buffer1_);
    const LocationID buffer2 = selectedId(buffer2_);
    const LocationID exit = selectedId(exit_);

    if (!entry.isValid() && !exit.isValid()) {
        if (buffer1.isValid() || buffer2.isValid()) {
            error = tr("Select an entry and exit location.");
            return false;
        }
        return true;
    }
    if (!entry.isValid()) {
        error = tr("Select an entry location.");
        return false;
    }
    if (!exit.isValid()) {
        error = tr("Select an exit location.");
        return false;
    }
    chain.push_back(entry);
    protocols.push_back(selectedProtocol(entry_, entryProtocol_));
    if (buffer1.isValid()) {
        chain.push_back(buffer1);
        protocols.push_back(selectedProtocol(buffer1_, buffer1Protocol_));
    }
    if (buffer2.isValid()) {
        chain.push_back(buffer2);
        protocols.push_back(selectedProtocol(buffer2_, buffer2Protocol_));
    }
    chain.push_back(exit);
    protocols.push_back(selectedProtocol(exit_, exitProtocol_));

    QSet<QString> seen;
    for (const LocationID &id : chain) {
        const QString key = id.getHashString();
        if (seen.contains(key)) {
            error = tr("Each hop must be a different location.");
            chain.clear();
            protocols.clear();
            return false;
        }
        seen.insert(key);
    }
    if (chain.size() < 2) {
        error = tr("A multi-hop chain needs at least an entry and an exit.");
        chain.clear();
        protocols.clear();
        return false;
    }
    return true;
}

void MultiHopChainPane::updateSummary()
{
    auto setInvalid = [this](bool invalid) {
        summary_->setProperty("invalid", invalid);
        summary_->style()->unpolish(summary_);
        summary_->style()->polish(summary_);
    };
    const auto setStatus = [this, &setInvalid](const QString &text, bool invalid, bool enabled) {
        summary_->setText(text);
        summary_->setVisible(!text.isEmpty());
        setInvalid(invalid);
        apply_->setEnabled(enabled);
    };

    if (options_.size() < 2) {
        setStatus(tr("At least two locations are required to configure multi-hop."), true, false);
        return;
    }

    QVector<LocationID> chain;
    QVector<int> protocols;
    QString error;
    if (!buildChain(chain, protocols, error)) {
        setStatus(error.isEmpty() ? tr("Choose an entry and exit location.") : error, true, false);
        return;
    }

    setStatus(QString(), false, true);
}

void MultiHopChainPane::onApply()
{
    QVector<LocationID> chain;
    QVector<int> protocols;
    QString error;
    if (!buildChain(chain, protocols, error)) {
        showError(error);
        return;
    }

    if (backend_) {
        backend_->setMultiHopChain(chain, protocols);
    }
    emit chainApplied();
    if (embedded_) {
        apply_->setText(tr("Applied"));
        QTimer::singleShot(1500, this, [this]() { apply_->setText(tr("Apply")); });
        return;
    }
    accept();
}
