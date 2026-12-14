/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"
#include "debug/Stream.h"
#include "http/one/Parser.h"
#include "http/one/Tokenizer.h"
#include "parser/Tokenizer.h"
#include "sbuf/Stream.h"

/// Extracts a quoted-string from between DQUOTE prefix/suffix.
/// \param http1p0 whether to prohibit \-escaped characters in quoted strings
/// \throws InsufficientInput when input can be a token _prefix_
/// \returns extracted quoted string (without quotes and with chars unescaped)
SBuf
Http::One::ParseQuotedString(Parser::Tokenizer &tok, const bool http1p0)
{
    // a quoted-string has at least 2*DQUOTE
    if (tok.buf().length() < 2)
        throw InsufficientInput();

    SBuf checkpoint = tok.buf();

    if (!tok.skipOne(CharacterSet::DQUOTE))
        throw TextException("invalid input while expecting an HTTP quoted-string", Here());

    /*
     * Latest 'qdtext' characterset is defined in CharacterSet::QDTEXT
     *
     * RFC 1945 defines a slightly different set of valid characters:
     *
     *  qdtext         = <any CHAR except <"> and CTLs,
     *                   but including LWS>
     *
     *   inclusive of LWS (which contains CR, LF, SP, HTAB)
     *   exclusive of 0x80-0xFF
     *   includes 0x5C ('\') as just a regular character
     */
    static const CharacterSet lwsChars = (CharacterSet::WSP + CharacterSet::CR + CharacterSet::LF).rename("LWS (HTTP/1.0)");
    static const CharacterSet qdtext1p0 = (CharacterSet::CHAR - CharacterSet::DQUOTE - CharacterSet::CTL + lwsChars).rename("qdtext (HTTP/1.0)");

    // best we can do is a conditional reference since http1p0 value may change per-client
    const CharacterSet &tokenChars = (http1p0 ? qdtext1p0 : CharacterSet::QDTEXT);

    SBuf parsedToken;

    while (!tok.atEnd()) {
        SBuf qdText;
        if (tok.prefix(qdText, tokenChars))
            parsedToken.append(qdText);

        if (!http1p0 && tok.skip('\\')) { // HTTP allows quoted-pair, except HTTP/1.0 does not
            if (tok.atEnd())
                break;

            /* RFC 9110 section 5.6.4
             *
             * The backslash octet ("\") can be used as a single-octet quoting
             * mechanism within quoted-string and comment constructs.  Recipients
             * that process the value of a quoted-string MUST handle a quoted-pair
             * as if it were replaced by the octet following the backslash.
             *
             *   quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )
             */
            static const CharacterSet qPairChars = CharacterSet::HTAB + CharacterSet::SP + CharacterSet::VCHAR + CharacterSet::OBSTEXT;
            SBuf escaped;
            if (!tok.prefix(escaped, qPairChars, 1)) {
                tok.reset(checkpoint);
                throw TexcHere("invalid escaped character in quoted-pair");
            }

            parsedToken.append(escaped);
            continue;
        }

        if (tok.skipOne(CharacterSet::DQUOTE))
            return parsedToken; // may be empty

        if (tok.atEnd())
            break;

        tok.reset(checkpoint);
        throw TexcHere(ToSBuf("invalid bytes for set ", tokenChars.name));
    }

    tok.reset(checkpoint);
    throw Http::One::InsufficientInput();
}

SBuf
Http::One::tokenOrQuotedString(Parser::Tokenizer &tok, const bool http1p0)
{
    if (tok.atEnd())
        throw InsufficientInput();

    if (CharacterSet::DQUOTE[tok.buf()[0]])
        return ParseQuotedString(tok, http1p0);

    SBuf checkpoint = tok.buf();
    SBuf parsedToken;
    if (!tok.prefix(parsedToken, CharacterSet::TCHAR))
        throw TexcHere("invalid input while expecting an HTTP token");

    if (tok.atEnd()) {
        tok.reset(checkpoint);
        throw InsufficientInput();
    }

    // got the complete token
    return parsedToken;
}

