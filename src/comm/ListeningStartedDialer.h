/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_COMM_LISTENINGSTARTEDDIALER_H
#define SQUID_SRC_COMM_LISTENINGSTARTEDDIALER_H

#include "anyp/PortCfg.h"
#include "base/AsyncCallbacks.h"
#include "base/Subscription.h"
#include "comm/forward.h"
#include "ipc/StartListening.h"

#include <iosfwd>

namespace Comm
{

// TODO: Remove this custom dialer and simplify by creating the TcpAcceptor
// subscription later, inside clientListenerConnectionOpened() callback, just
// like htcpOpenPorts(), icpOpenPorts(), and snmpPortOpened() do it.
/// dials clientListenerConnectionOpened call
class ListeningStartedDialer:
    public CallDialer,
    public WithAnswer<Ipc::StartListeningAnswer>
{
public:
    typedef void (*Handler)(AnyP::PortCfgPointer &portCfg, const Ipc::FdNoteId note, const Subscription::Pointer &sub);
    ListeningStartedDialer(Handler aHandler, AnyP::PortCfgPointer &aPortCfg, const Ipc::FdNoteId note, const Subscription::Pointer &aSub):
        handler(aHandler), portCfg(aPortCfg), portTypeNote(note), sub(aSub) {}

    /* CallDialer API */
    void print(std::ostream &os) const override {
        os << '(' << answer_ << ", " << FdNote(portTypeNote) << " port=" << (void*)&portCfg << ')';
    }

    virtual bool canDial(AsyncCall &) const { return true; }
    virtual void dial(AsyncCall &) { (handler)(portCfg, portTypeNote, sub); }

    /* WithAnswer API */
    Ipc::StartListeningAnswer &answer() override { return answer_; }

public:
    Handler handler;

private:
    // answer_.conn (set/updated by IPC code) is portCfg.listenConn (used by us)
    Ipc::StartListeningAnswer answer_; ///< StartListening() results
    AnyP::PortCfgPointer portCfg;   ///< from HttpPortList
    Ipc::FdNoteId portTypeNote;    ///< Type of IPC socket being opened
    Subscription::Pointer sub; ///< The handler to be subscribed for this connection listener
};

} // namespace Comm

#endif /* SQUID_SRC_COMM_LISTENINGSTARTEDDIALER_H */
