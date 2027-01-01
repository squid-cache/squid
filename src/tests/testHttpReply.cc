/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"
#include <cppunit/TestAssert.h>

#include "compat/cppunit.h"
#include "HttpHeader.h"
#include "HttpReply.h"
#include "mime_header.h"
#include "SquidConfig.h"
#include "unitTestMain.h"

class TestHttpReply : public CPPUNIT_NS::TestFixture
{
    CPPUNIT_TEST_SUITE(TestHttpReply);
    CPPUNIT_TEST(testSanityCheckFirstLine);
    CPPUNIT_TEST(testOlderThan);
    CPPUNIT_TEST(testSupplyMissingDate);
    CPPUNIT_TEST_SUITE_END();

protected:
    void testSanityCheckFirstLine();
    void testOlderThan();
    void testSupplyMissingDate();
};

CPPUNIT_TEST_SUITE_REGISTRATION( TestHttpReply );

class SquidConfig Config;

/* stub functions to link successfully */

#include "MemObject.h"
int64_t
MemObject::endOffset() const
{
    return 0;
}

/* end */

/// customizes our test setup
class MyTestProgram: public TestProgram
{
public:
    /* TestProgram API */
    void startup() override;
};

void
MyTestProgram::startup()
{
    Mem::Init();
    httpHeaderInitModule();
}

void
TestHttpReply::testSanityCheckFirstLine()
{
    MemBuf input;
    HttpReply engine;
    Http::StatusCode error = Http::scNone;
    size_t hdr_len;
    input.init();

    // a valid status line
    input.append("HTTP/1.1 200 Okay\n\n", 19);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 1 && engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1    200  Okay     \n\n", 28);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 2 && engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

#if TODO // these cases are only checked after parse...
    // invalid status line
    input.append("HTTP/1.1 999 Okay\n\n", 19);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 3 && !engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1    2000  Okay     \n\n", 29);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 4 && engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;
#endif

    // valid ICY protocol status line
    input.append("ICY 200 Okay\n\n", 14);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;
    /* NP: the engine saves details about the protocol. even when being reset :( */
    engine.protoPrefix="HTTP/";
    engine.reset();

    // empty status line
    input.append("\n\n", 2);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 5 && !engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    input.append("      \n\n", 8);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT( 6 && !engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    // status line with no message
    input.append("HTTP/1.1 200\n\n", 14); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1 200 \n\n", 15); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    // incomplete (short) status lines... not sane (yet), but no error either.
    input.append("H", 1);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/", 5);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1", 6);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1", 8);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1 ", 9); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1    20", 14);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scNone);
    input.reset();
    error = Http::scNone;

    // status line with no status
    input.append("HTTP/1.1 \n\n", 11);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1     \n\n", 15);
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    input.append("HTTP/1.1  Okay\n\n", 16); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    // status line with nul-byte
    input.append("HTTP/1.1" "\0" "200 Okay\n\n", 19); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;

    // status line with negative status
    input.append("HTTP/1.1 -000\n\n", 15); /* real case seen */
    hdr_len = headersEnd(input.content(),input.contentSize());
    CPPUNIT_ASSERT(!engine.sanityCheckStartLine(input.content(), hdr_len, &error) );
    CPPUNIT_ASSERT_EQUAL(error, Http::scInvalidHeader);
    input.reset();
    error = Http::scNone;
}

/// parses the given response header, including its status line
static HttpReply::Pointer
ParseReply(const char * const raw)
{
    const HttpReply::Pointer reply = new HttpReply;
    CPPUNIT_ASSERT(reply->parseCharBuf(raw, strlen(raw)));
    return reply;
}

void
TestHttpReply::testOlderThan()
{
    const auto older = ParseReply("HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n");
    const auto newer = ParseReply("HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:38 GMT\r\n\r\n");
    CPPUNIT_ASSERT(older->date > 0);
    CPPUNIT_ASSERT_EQUAL(older->date + 1, newer->date);

    CPPUNIT_ASSERT(older->olderThan(newer.getRaw()));
    CPPUNIT_ASSERT(!newer->olderThan(older.getRaw()));
    CPPUNIT_ASSERT(!older->olderThan(older.getRaw()));
    CPPUNIT_ASSERT(!older->olderThan(nullptr));

    // the Epoch is a valid Date value
    const auto epoch = ParseReply("HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n");
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(0), epoch->date);
    CPPUNIT_ASSERT(epoch->olderThan(older.getRaw()));
    CPPUNIT_ASSERT(!older->olderThan(epoch.getRaw()));
    CPPUNIT_ASSERT(!epoch->olderThan(epoch.getRaw()));

    // a reply without a Date value is older than any reply that has one
    const auto dateless = ParseReply("HTTP/1.1 200 OK\r\nServer: test\r\n\r\n");
    CPPUNIT_ASSERT(dateless->date < 0);
    CPPUNIT_ASSERT(dateless->olderThan(older.getRaw()));
    CPPUNIT_ASSERT(dateless->olderThan(epoch.getRaw()));
    CPPUNIT_ASSERT(!older->olderThan(dateless.getRaw()));
    CPPUNIT_ASSERT(!epoch->olderThan(dateless.getRaw()));
    CPPUNIT_ASSERT(!dateless->olderThan(dateless.getRaw()));
    CPPUNIT_ASSERT(!dateless->olderThan(nullptr));

    // same for a reply with a malformed Date value
    const auto malformed = ParseReply("HTTP/1.1 200 OK\r\nDate: 1994-11-06T08:49:37Z\r\n\r\n");
    CPPUNIT_ASSERT(malformed->date < 0);
    CPPUNIT_ASSERT(malformed->olderThan(older.getRaw()));
    CPPUNIT_ASSERT(!older->olderThan(malformed.getRaw()));
    CPPUNIT_ASSERT(!malformed->olderThan(dateless.getRaw()));
}

void
TestHttpReply::testSupplyMissingDate()
{
    const auto stored = ParseReply("HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n");
    const auto receptionTime = stored->date + 10;

    // adds a missing Date header field
    const auto dateless = ParseReply("HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\n\r\n");
    CPPUNIT_ASSERT(!dateless->header.has(Http::HdrType::DATE));
    CPPUNIT_ASSERT(dateless->olderThan(stored.getRaw()));
    dateless->supplyMissingDate(receptionTime);
    CPPUNIT_ASSERT_EQUAL(receptionTime, dateless->date);
    CPPUNIT_ASSERT_EQUAL(receptionTime, dateless->header.getTime(Http::HdrType::DATE));
    CPPUNIT_ASSERT_EQUAL(receptionTime + 60, dateless->expires);
    CPPUNIT_ASSERT(!dateless->olderThan(stored.getRaw()));
    CPPUNIT_ASSERT(stored->olderThan(dateless.getRaw()));

    // replaces a Date header field that has a malformed value
    const auto malformed = ParseReply("HTTP/1.1 200 OK\r\nDate: 1994-11-06T08:49:37Z\r\n\r\n");
    CPPUNIT_ASSERT(malformed->header.has(Http::HdrType::DATE));
    CPPUNIT_ASSERT(malformed->date < 0);
    malformed->supplyMissingDate(receptionTime);
    CPPUNIT_ASSERT_EQUAL(receptionTime, malformed->date);
    CPPUNIT_ASSERT_EQUAL(receptionTime, malformed->header.getTime(Http::HdrType::DATE));
    CPPUNIT_ASSERT(!malformed->olderThan(stored.getRaw()));

    // keeps a valid Date value, including the Epoch
    const auto originalDate = stored->date;
    stored->supplyMissingDate(receptionTime);
    CPPUNIT_ASSERT_EQUAL(originalDate, stored->date);
    CPPUNIT_ASSERT_EQUAL(originalDate, stored->header.getTime(Http::HdrType::DATE));

    const auto epoch = ParseReply("HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n");
    epoch->supplyMissingDate(receptionTime);
    CPPUNIT_ASSERT_EQUAL(static_cast<time_t>(0), epoch->date);
}

int
main(int argc, char *argv[])
{
    return MyTestProgram().run(argc, argv);
}

