/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#ifndef SQUID_SRC_HTTP_TOKENIZER_H
#define SQUID_SRC_HTTP_TOKENIZER_H

#include "parser/Tokenizer.h"

namespace Http
{

/**
 * Lexical processor to tokenize a buffer containing HTTP.
 *
 * This class extends the generic tokenizer to process
 * the HTTP version-agnostic lexicon defined in RFC 9110.
 *
 * \see ::Parser::Tokenizer for protocol-agnostic API details
 */
class Tokenizer : public ::Parser::Tokenizer
{
public:
    Tokenizer(SBuf &s) : ::Parser::Tokenizer(s) {}

    /// Whitespace between regular protocol elements.
    /// Seen in RFCs as BWS, SP or HTAB but may be "relaxed" by us.
    /// See also: DelimiterCharacters().
    static const CharacterSet &WhitespaceCharacters();

    /// Whitespace between protocol elements in restricted contexts like
    /// request line, status line, asctime-date, and credentials
    /// Seen in RFCs as SP but may be "relaxed" by us.
    /// See also: WhitespaceCharacters().
    /// XXX: Misnamed and overused.
    static const CharacterSet &DelimiterCharacters();

    /// characters HTTP permits tolerant parsers to accept as delimiters
    /// See also: DelimiterCharacters().
    static const CharacterSet &RelaxedDelimiterCharacters();

    //// Process RFC 9110 section 5.6.3 OWS ("optional" whitespace).
    void skipOws() { skipAll(CharacterSet::WSP); }

    /// Process RFC 9110 section 5.6.3 RWS ("required" whitespace).
    /// \returns true when at least 1 WSP character was skipped
    bool skipRws() { return (skipAll(CharacterSet::WSP) != 0); }

    /** Process RFC 9110 section 5.6.3 BWS ("bad" whitespace).
     *
     * Skips and, if needed, warns about any BWS found.
     *
     * \sa WhitespaceCharacters() for the definition of BWS characters.
     *
     * An alternative definition of BWS can be given if required. For example;
     * CharacterSet::WSP if the next element may start with CR or any other character
     * from RelaxedDelimiterCharacters().
     *
     * \throws InsufficientInput when the end of BWS cannot be confirmed.
     */
    void skipBws(const char *description, const CharacterSet &bwsChars = WhitespaceCharacters());

};

} // namespace Http

#endif /* SQUID_SRC_HTTP_TOKENIZER_H */
