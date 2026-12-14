/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"
#include "base/CharacterSet.h"
#include "compat/cppunit.h"
#include "http/one/Parser.h"
#include "http/one/Tokenizer.h"
#include "parser/Tokenizer.h"
#include "sbuf/Stream.h"
#include "unitTestMain.h"

#include <vector>

class TestHttpTokenizer : public CPPUNIT_NS::TestFixture
{
    CPPUNIT_TEST_SUITE(TestHttpTokenizer);
    CPPUNIT_TEST(testQuotedString);
    CPPUNIT_TEST_SUITE_END();

protected:
    void testQuotedString();
    // TODO: void testTokenOrQuotedString();
};
CPPUNIT_TEST_SUITE_REGISTRATION(TestHttpTokenizer);

void
TestHttpTokenizer::testQuotedString()
{
    class checkMeta
    {
    public:
        SBuf buf = SBuf();
        SBuf result = SBuf();
        SBuf remains = SBuf();
        bool valid = true; // _first_ item in buffer is quoted-string
        bool needMoreData = false;
        bool http1p0 = true; // HTTP/1.0 applicable
        bool http1p1 = true; // HTTP/1.1 applicable
    };

    std::vector<checkMeta> testValues = {
        /* valid quoted-string edge cases */
        checkMeta({ .buf = SBuf(""), .needMoreData = true }),
        checkMeta({ .buf = SBuf("\""), .needMoreData = true }),
        checkMeta({ .buf = SBuf("\"A"), .needMoreData = true }),
        checkMeta({ .buf = SBuf("\"\""), .result = SBuf("") }),
        checkMeta({ .buf = SBuf("\"\"\""), .result = SBuf(""), .remains = SBuf("\"") }),
        checkMeta({ .buf = SBuf("\"A\""), .result = SBuf("A") }),
        checkMeta({ .buf = SBuf("\"AB"), .needMoreData = true }),
        checkMeta({ .buf = SBuf("\"AB\""), .result = SBuf("AB") }),
        checkMeta({ .buf = SBuf("\"AB\" "), .result = SBuf("AB"), .remains = SBuf(" ") }),
        checkMeta({ .buf = SBuf("\"AB\", "), .result = SBuf("AB"), .remains = SBuf(", ") }),
        checkMeta({ .buf = SBuf("\"AB\"\""), .result = SBuf("AB"), .remains = SBuf("\"") }),
        checkMeta({ .buf = SBuf("\"AB,\" "), .result = SBuf("AB,"), .remains = SBuf(" ") }),

        /* prefix exists, not a quoted-string */
        checkMeta({ .buf = SBuf(" \"A\""), .valid = false }),
        checkMeta({ .buf = SBuf(" "), .needMoreData = true }),
        checkMeta({ .buf = SBuf(" \""), .valid = false }),
        checkMeta({ .buf = SBuf(" \"A"), .valid = false }),
        checkMeta({ .buf = SBuf(" \"A\""), .valid = false }),
        checkMeta({ .buf = SBuf("A"), .needMoreData = true }),
        checkMeta({ .buf = SBuf("A\""), .valid = false }),
        checkMeta({ .buf = SBuf("A\""), .valid = false }),
        checkMeta({ .buf = SBuf("A\"\""), .valid = false }),
        checkMeta({ .buf = SBuf("A\"B"), .valid = false }),
        checkMeta({ .buf = SBuf("A\"B\""), .valid = false }),
        checkMeta({ .buf = SBuf("\\"), .needMoreData = true }),
        checkMeta({ .buf = SBuf("\\\""), .valid = false }),
        checkMeta({ .buf = SBuf("\\\"A\""), .valid = false }),

        /* HTTP/1.1 \-escaping special cases */
        checkMeta({ .buf = SBuf("\"\\ZZZ\""), .result = SBuf("ZZZ"), .http1p0 = false }),
        checkMeta({ .buf = SBuf("\"Z\\ZZ\""), .result = SBuf("ZZZ"), .http1p0 = false }),
        checkMeta({ .buf = SBuf("\"ZZ\\Z\""), .result = SBuf("ZZZ"), .http1p0 = false }),
        checkMeta({ .buf = SBuf("\"ZZ\"\\Z"), .result = SBuf("ZZ"), .remains = SBuf("\\Z") }),
        checkMeta({ .buf = SBuf("\"\\\"ZZZ"), .result = SBuf("\\"), .remains = SBuf("ZZZ"), .http1p1 = false }),
        checkMeta({ .buf = SBuf("\"\\\"ZZZ"), .needMoreData = true, .http1p0 = false }),
        checkMeta({ .buf = SBuf("\"\\\"\\Z\"ZZ"), .result = SBuf("\\"), .remains = SBuf("\\Z\"ZZ"), .http1p1 = false }),
        checkMeta({ .buf = SBuf("\"\\\"\\Z\"ZZ"), .result = SBuf("\"Z"), .remains = SBuf("ZZ"), .http1p0 = false })
    };

    // auto-generate tests for quoted-string containing all 8-bit characters
    for (int i = 0; i < 256; i++) {

        static const CharacterSet quoteChars = CharacterSet("quote", "\"\\");
        if (quoteChars[i])
            continue; // special cases handled above

        static const SBuf trailer = SBuf("trailer");

        // TODO: when Http::Tokenizer makes them public, use the same definition the parser does.
        // until then, keep these in sync with Http::One::ParseQuotedString() local static's
        static const CharacterSet lwsChars = (CharacterSet::CR + CharacterSet::LF + CharacterSet::WSP).rename("LWS (HTTP.1.0)");
        static const CharacterSet qdtextChars = ((CharacterSet::CHAR - CharacterSet::DQUOTE - CharacterSet::CTL) + lwsChars).rename("qdtext HTTP(1.0)");
        static const CharacterSet qPairChars = CharacterSet::HTAB + CharacterSet::SP + CharacterSet::VCHAR + CharacterSet::OBSTEXT;

        // HTTP/1.0: qdtext
        checkMeta check1 = {
            .buf = ToSBuf('"',char(i),'"',trailer, i),
            .result = (qdtextChars[i] ? ToSBuf(char(i)) : SBuf()),
            .remains = ToSBuf(trailer, i),
            .valid = qdtextChars[i],
            .http1p1 = false // HTTP/1.0 specific test
        };
        testValues.emplace_back(check1);

        // HTTP/1.1+: qdtext
        checkMeta check3 = {
            .buf = ToSBuf('"',char(i),'"',trailer,i),
            .result = (CharacterSet::QDTEXT[i] ? ToSBuf(char(i)) : SBuf()),
            .remains = ToSBuf(trailer, i),
            .valid = CharacterSet::QDTEXT[i],
            .needMoreData = CharacterSet::DQUOTE[i],
            .http1p0 = false // HTTP/1.1 specific test
        };
        testValues.emplace_back(check3);

        // HTTP/1.0: does not support \-escaping
        checkMeta check2 = {
            .buf = ToSBuf("\"\\",char(i),'"',trailer,i),
            .result = (qdtextChars[i] ? ToSBuf("\\",char(i)) : SBuf()),
            .remains = ToSBuf(trailer, i),
            .valid = qdtextChars[i],
            .http1p1 = false // HTTP/1.1 specific test
        };
        testValues.emplace_back(check2);

        // HTTP/1.1+: \-escaping
        checkMeta check4 = {
            .buf = ToSBuf("\"\\",char(i),'"',trailer,i),
            .result = ToSBuf(char(i)),
            .remains = ToSBuf(trailer, i),
            .valid = qPairChars[i],
            .http1p0 = false // HTTP/1.1 specific test
        };
        testValues.emplace_back(check4);
    }

    int count = 0;
    for (const auto &i : testValues) {

        // HTTP/1.0 quoted-string parse
        if (i.http1p0) {
            Http1::Parser::Tokenizer tok(i.buf);
            SBuf result;

            if (i.needMoreData)
                CPPUNIT_ASSERT_THROW((result = Http1::ParseQuotedString(tok, true)), Http1::InsufficientInput);
            else if (!i.valid)
                CPPUNIT_ASSERT_THROW((result = Http1::ParseQuotedString(tok, true)), TextException);
            else
                CPPUNIT_ASSERT_EQUAL((result = Http1::ParseQuotedString(tok, true)), i.result);

            if (i.valid && !i.needMoreData) {
                // position correctly incremented past quoted-string
                CPPUNIT_ASSERT_EQUAL(tok.remaining(), i.remains);
            } else {
                // no change to the raw data, including next-character position
                CPPUNIT_ASSERT_EQUAL(tok.remaining(), i.buf);
            }
        }

        // HTTP/1.1 quoted-string parse
        if (i.http1p1) {
            Http1::Parser::Tokenizer tok(i.buf);
            SBuf result;

            if (i.needMoreData)
                CPPUNIT_ASSERT_THROW((result = Http1::ParseQuotedString(tok, false)), Http1::InsufficientInput);
            else if (!i.valid)
                CPPUNIT_ASSERT_THROW((result = Http1::ParseQuotedString(tok, false)), TextException);
            else
                CPPUNIT_ASSERT_EQUAL((result = Http1::ParseQuotedString(tok, false)), i.result);

            if (i.valid && !i.needMoreData) {
                // position correctly incremented past quoted-string
                CPPUNIT_ASSERT_EQUAL(tok.remaining(), i.remains);
            } else {
                // no change to the raw data, including next-character position
                CPPUNIT_ASSERT_EQUAL(tok.remaining(), i.buf);
            }
        }
    }
}

int
main(int argc, char *argv[])
{
    return TestProgram().run(argc, argv);
}
