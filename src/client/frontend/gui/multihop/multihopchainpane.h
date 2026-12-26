#pragma once

#include <QDialog>
#include <QPair>
#include <QPointer>
#include <QPushButton>
#include <QString>
#include <QVariant>
#include <QVector>

#include "types/locationid.h"

class Backend;
class QEnterEvent;
class QLabel;
class QPropertyAnimation;
namespace CommonWidgets { class ComboMenuWidget; }

class MultiHopProtocolDropdown : public QPushButton
{
    Q_OBJECT
public:
    explicit MultiHopProtocolDropdown(QWidget *parent = nullptr);
    ~MultiHopProtocolDropdown() override;

    void addItem(const QString &text, const QVariant &data);
    int count() const { return items_.size(); }
    QVariant currentData() const;
    int findData(const QVariant &data) const;
    void setCurrentIndex(int index);
    void setForcedText(const QString &text);

signals:
    void currentIndexChanged(int index);

protected:
    void paintEvent(QPaintEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private slots:
    void showMenu();
    void onItemClicked(const QString &text, const QVariant &data);

private:
    QVector<QPair<QString, QVariant>> items_;
    QString forcedText_;
    int currentIndex_ = -1;
    bool hover_ = false;
    CommonWidgets::ComboMenuWidget *menu_ = nullptr;
};

class MultiHopChainPane : public QDialog
{
    Q_OBJECT
public:
    explicit MultiHopChainPane(Backend *backend, QWidget *parent = nullptr, bool embedded = false);
    ~MultiHopChainPane() override;

public slots:
    void refreshLocations();

signals:
    void chainApplied();

protected:
    bool eventFilter(QObject *object, QEvent *event) override;

private slots:
    void onApply();
    void onSelectionChanged();

private:
    struct LocationOption {
        LocationID id;
        QString displayName;
        QString country;
        QString shortName;
        QString customProtocolText;
    };

    Backend *backend_;
    bool embedded_;
    QVector<LocationOption> options_;
    QPushButton *entry_;
    QPushButton *buffer1_;
    QPushButton *buffer2_;
    QPushButton *exit_;
    MultiHopProtocolDropdown *entryProtocol_;
    MultiHopProtocolDropdown *buffer1Protocol_;
    MultiHopProtocolDropdown *buffer2Protocol_;
    MultiHopProtocolDropdown *exitProtocol_;
    QLabel *summary_;
    QLabel *warning_;
    QLabel *error_;
    QPushButton *apply_;
    QWidget *entryGap_ = nullptr;
    QWidget *buffer1Gap_ = nullptr;
    QWidget *buffer2Gap_ = nullptr;
    QWidget *addBufferGap_ = nullptr;
    QWidget *buffer1Row_ = nullptr;
    QWidget *buffer2Row_ = nullptr;
    QWidget *addBufferRow_ = nullptr;
    QPushButton *addBufferButton_ = nullptr;
    QPropertyAnimation *entryGapAnim_ = nullptr;
    QPropertyAnimation *buffer1GapAnim_ = nullptr;
    QPropertyAnimation *buffer2GapAnim_ = nullptr;
    QPropertyAnimation *addBufferGapAnim_ = nullptr;
    QPropertyAnimation *buffer1Anim_ = nullptr;
    QPropertyAnimation *buffer2Anim_ = nullptr;
    QPropertyAnimation *addBufferAnim_ = nullptr;
    bool buffer1Visible_ = false;
    bool buffer2Visible_ = false;

    void rebuildOptions();
    void applyChainToUi(const QVector<LocationID> &chain, const QVector<int> &protocols);
    bool buildChain(QVector<LocationID> &chain, QVector<int> &protocols, QString &error) const;
    int optionIndex(const LocationID &id) const;
    int selectedOptionIndex(QPushButton *picker) const;
    void setSelectedOptionIndex(QPushButton *picker, int optionIndex);
    void updatePickerElide(QPushButton *picker);
    int selectedProtocol(QPushButton *picker, MultiHopProtocolDropdown *protocolCombo) const;
    void setProtocolOverride(QPushButton *picker, MultiHopProtocolDropdown *protocolCombo, int protocol);
    void updateProtocolPickers();
    void onPickerTriggered(QPushButton *picker, int optionIndex);
    void refreshMenuAvailability();
    void updateSummary();
    void updateEnabledState();
    void showError(const QString &error);
    void openLocationPicker(QPushButton *picker);
    void onAddBufferClicked();
    void removeNewBufferRow(QPushButton *picker);
    void setBufferRowsVisible(bool b1, bool b2, bool animate);
    void animateRow(QWidget *row, bool show, int targetHeight, bool animate, QPropertyAnimation *&anim);
    int bufferRowHeight() const;
    int gapRowHeight() const;
    int addBufferRowHeight() const;
    QPointer<QWidget> locationPicker_;
    QPointer<QPushButton> pendingNewBufferPicker_;
};
