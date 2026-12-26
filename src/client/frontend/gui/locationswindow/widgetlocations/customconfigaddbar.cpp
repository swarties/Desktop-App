#include "customconfigaddbar.h"

#include <QEnterEvent>
#include <QPainter>

#include "commongraphics/commongraphics.h"
#include "dpiscalemanager.h"
#include "graphicresources/fontmanager.h"

namespace GuiLocations {

CustomConfigAddBar::CustomConfigAddBar(QWidget *parent) : QAbstractButton(parent)
{
    setFocusPolicy(Qt::NoFocus);
    setCursor(Qt::PointingHandCursor);
    setAttribute(Qt::WA_Hover, true);
}

QSize CustomConfigAddBar::sizeHint() const
{
    return QSize(WINDOW_WIDTH * G_SCALE, height());
}

void CustomConfigAddBar::updateScaling()
{
    updateGeometry();
    update();
}

void CustomConfigAddBar::paintEvent(QPaintEvent *event)
{
    Q_UNUSED(event);

    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing, true);
    const qreal initOpacity = painter.opacity();

    // Match the other bottom ribbons.
    const bool highlighted = hovered_ || isDown();
    painter.setOpacity(0.05);
    painter.fillRect(QRect(0, 0, sizeHint().width(), height()), Qt::white);
    if (highlighted) {
        painter.setOpacity(1.0);
        painter.fillRect(QRect(0, 0, sizeHint().width(), height()), QColor(255, 255, 255, 13));
    }
    painter.setPen(QPen(Qt::white, 1 * G_SCALE));
    painter.setBrush(Qt::NoBrush);
    painter.setOpacity(0.15);
    painter.drawLine(2 * G_SCALE, 0, sizeHint().width() - 1 * G_SCALE, 0);
    painter.setOpacity(1.0);

    const int bottomLineHeight = 1 * G_SCALE;
    painter.fillRect(QRect(0, height() - bottomLineHeight, sizeHint().width(), bottomLineHeight),
                     FontManager::instance().getMidnightColor());

    const QColor foreground = highlighted ? QColor(255, 255, 255, 245) : QColor(255, 255, 255, 175);

    QFont font = FontManager::instance().getFont(14, QFont::Medium);
    const QString label = tr("Add custom config");
    const int labelX = qRound(56 * G_SCALE);
    const qreal cy = height() / 2.0;
    const qreal half = 7 * G_SCALE;
    const qreal cx = 28 * G_SCALE;

    painter.setOpacity(initOpacity);
    painter.setPen(QPen(foreground, qMax(1.0, 1.8 * G_SCALE), Qt::SolidLine, Qt::RoundCap));
    painter.drawLine(QPointF(cx, cy - half), QPointF(cx, cy + half));
    painter.drawLine(QPointF(cx - half, cy), QPointF(cx + half, cy));

    painter.setFont(font);
    painter.setPen(foreground);
    const QRect textRect(labelX, 0, width() - labelX, height());
    painter.drawText(textRect, Qt::AlignVCenter | Qt::AlignLeft, label);
}

void CustomConfigAddBar::enterEvent(QEnterEvent *event)
{
    hovered_ = true;
    update();
    QAbstractButton::enterEvent(event);
}

void CustomConfigAddBar::leaveEvent(QEvent *event)
{
    hovered_ = false;
    update();
    QAbstractButton::leaveEvent(event);
}

} // namespace GuiLocations
