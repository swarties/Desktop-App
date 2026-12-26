#pragma once

#include <QAbstractButton>

namespace GuiLocations {

// Always-visible "+ Add custom config" bar shown at the bottom of the custom configs tab.
class CustomConfigAddBar : public QAbstractButton
{
    Q_OBJECT
public:
    explicit CustomConfigAddBar(QWidget *parent = nullptr);

    QSize sizeHint() const override;
    void updateScaling();

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    bool hovered_ = false;
};

} // namespace GuiLocations
