#pragma once

#include <QString>
#include <QVector>

#include "types/locationid.h"
#include "types/protocol.h"

namespace types {

// Core multi-hop chain model. A chain is either empty/single (upstream behavior), entry+exit,
// or entry -> one or more buffers -> exit. Every hop is protocol-agnostic; loopback
// stunnel/wstunnel transports flag isSubTransport so they do not consume a separate slot.
enum class ChainRole {
    Single,
    Entry,
    Buffer,
    Exit,
};

struct ChainHopSpec
{
    ChainRole role = ChainRole::Single;
    LocationID locationId;
    Protocol protocol;
    QString hostname;
    QString ip;
    uint16_t port = 0;
    uint32_t fwmark = 0;
    bool isSubTransport = false;
};

struct ChainSpec
{
    static constexpr int kMaxHops = 8;
    QVector<ChainHopSpec> hops;

    bool isValid(QString *error = nullptr) const
    {
        auto fail = [error](const QString &message) {
            if (error != nullptr) {
                *error = message;
            }
            return false;
        };
        if (hops.isEmpty()) {
            return true; // legacy single-server path
        }
        if (hops.size() > kMaxHops) {
            return fail(QStringLiteral("chain exceeds maximum hop count"));
        }
        if (hops.size() == 1) {
            if (hops[0].role == ChainRole::Buffer) {
                return fail(QStringLiteral("single hop cannot be a buffer"));
            }
            return true;
        }
        if (hops.front().role != ChainRole::Entry) {
            return fail(QStringLiteral("first hop must be entry"));
        }
        if (hops.back().role != ChainRole::Exit) {
            return fail(QStringLiteral("last hop must be exit"));
        }
        for (int i = 1; i + 1 < hops.size(); ++i) {
            if (hops[i].role != ChainRole::Buffer) {
                return fail(QStringLiteral("middle hops must be buffers"));
            }
        }
        return true;
    }
};

} // namespace types
