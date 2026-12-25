/*
 * Copyright (C) 1996-2026 The Squid Software Foundation and contributors
 *
 * Squid software is distributed under GPLv2+ license and includes
 * contributions from numerous individuals and organizations.
 * Please see the COPYING and CONTRIBUTORS files for details.
 */

#include "squid.h"
#include "unitTestMain.h"

#include <cppunit/extensions/HelperMacros.h>

#include <cstdio>
#include <string>

#include <unistd.h>

int basic_ldap_auth_main(int argc, char **argv);

#define main basic_ldap_auth_main
#include "../basic_ldap_auth.cc"
#undef main

static int stubBindResult = LDAP_SUCCESS;
static int stubCompareResult = LDAP_COMPARE_TRUE;

static void
stubScenario(const int bindResult, const int compareResult)
{
    stubBindResult = bindResult;
    stubCompareResult = compareResult;
}

static int stubHandle;

LDAP *
ldap_init(LDAP_CONST char *, int)
{
    return (LDAP *)&stubHandle;
}

int
ldap_initialize(LDAP **ldp, LDAP_CONST char *)
{
    *ldp = (LDAP *)&stubHandle;
    return LDAP_SUCCESS;
}

int
ldap_set_option(LDAP *, int, LDAP_CONST void *)
{
    return LDAP_SUCCESS;
}

int
ldap_start_tls_s(LDAP *, LDAPControl **, LDAPControl **)
{
    return LDAP_SUCCESS;
}

int
ldap_simple_bind_s(LDAP *, LDAP_CONST char *, LDAP_CONST char *)
{
    return stubBindResult;
}

int
ldap_compare_s(LDAP *, LDAP_CONST char *, LDAP_CONST char *, LDAP_CONST char *)
{
    return stubCompareResult;
}

int
ldap_get_option(LDAP *ld, int option, void *outvalue)
{
    /* The real library fails on a NULL handle WITHOUT setting the output
     * value; the pre-fix helper relied on that and printed "BH Success"
     * for every failure. The stub must replicate that behavior.
     */
    if (ld == nullptr)
        return LDAP_PARAM_ERROR;
    if (option == LDAP_OPT_ERROR_NUMBER)
        *static_cast<int *>(outvalue) = stubBindResult;
    return LDAP_SUCCESS;
}

char *
ldap_err2string(int err)
{
    const char *msg;
    switch (err) {
    case LDAP_INVALID_CREDENTIALS:
        msg = "Invalid credentials";
        break;
    default:
        msg = "LDAP error";
        break;
    }
    return const_cast<char *>(msg);
}

int
ldap_unbind(LDAP *)
{
    return LDAP_SUCCESS;
}

int
ldap_unbind_s(LDAP *)
{
    return LDAP_SUCCESS;
}

/* The missing-user test exercises the empty-result search path; the rest
 * of the search stubs only need to exist for linking. */

int
ldap_search_s(LDAP *, LDAP_CONST char *, int, LDAP_CONST char *,
              char **, int, LDAPMessage **res)
{
    *res = nullptr;
    return LDAP_SUCCESS;
}

LDAPMessage *
ldap_first_entry(LDAP *, LDAPMessage *)
{
    return nullptr;
}

char *
ldap_get_dn(LDAP *, LDAPMessage *)
{
    return nullptr;
}

int
ldap_msgfree(LDAPMessage *)
{
    return 0;
}

void
ldap_memfree(void *)
{
}

class TestBasicLdapAuth : public CPPUNIT_NS::TestFixture
{
    CPPUNIT_TEST_SUITE(TestBasicLdapAuth);
    CPPUNIT_TEST(testMainEmitsErrNotBh);
    CPPUNIT_TEST(testMainEmitsOk);
    CPPUNIT_TEST(testMainEmitsBhForInfraError);
    CPPUNIT_TEST(testMainEmitsErrForCompareFalse);
    CPPUNIT_TEST(testMainEmitsOkForCompareTrue);
    CPPUNIT_TEST(testMainEmitsErrForMissingUser);
    CPPUNIT_TEST_SUITE_END();

public:
    void setUp() override;
    void testMainEmitsErrNotBh();
    void testMainEmitsOk();
    void testMainEmitsBhForInfraError();
    void testMainEmitsErrForCompareFalse();
    void testMainEmitsOkForCompareTrue();
    void testMainEmitsErrForMissingUser();

private:
    static std::string runHelperMain(const int bindResult, const std::string &credentials,
                                     const int compareResult = LDAP_COMPARE_TRUE);
};

CPPUNIT_TEST_SUITE_REGISTRATION(TestBasicLdapAuth);

void
TestBasicLdapAuth::setUp()
{
    passwdattr = nullptr;
    searchfilter = nullptr;
}

std::string
TestBasicLdapAuth::runHelperMain(const int bindResult, const std::string &credentials,
                                 const int compareResult)
{
    stubScenario(bindResult, compareResult);

    int inPipe[2];
    int outPipe[2];
    CPPUNIT_ASSERT(pipe(inPipe) == 0);
    CPPUNIT_ASSERT(pipe(outPipe) == 0);
    CPPUNIT_ASSERT_EQUAL(static_cast<ssize_t>(credentials.size()),
                          write(inPipe[1], credentials.data(), credentials.size()));
    close(inPipe[1]);

    const int savedIn = dup(0);
    const int savedOut = dup(1);
    CPPUNIT_ASSERT(savedIn >= 0 && savedOut >= 0);
    dup2(inPipe[0], 0);
    dup2(outPipe[1], 1);
    close(inPipe[0]);
    close(outPipe[1]);
    clearerr(stdin);

    char *argv[] = {
        const_cast<char *>("basic_ldap_auth"),
        const_cast<char *>("-h"), const_cast<char *>("127.0.0.1"),
        const_cast<char *>("-b"), const_cast<char *>("dc=example,dc=com"),
        nullptr
    };
    basic_ldap_auth_main(5, argv);

    dup2(savedIn, 0);
    close(savedIn);
    dup2(savedOut, 1);
    close(savedOut);

    std::string output;
    char buf[256];
    ssize_t n;
    while ((n = read(outPipe[0], buf, sizeof(buf))) > 0)
        output.append(buf, static_cast<size_t>(n));
    close(outPipe[0]);
    return output;
}

void
TestBasicLdapAuth::testMainEmitsErrNotBh()
{
    const auto output = runHelperMain(LDAP_INVALID_CREDENTIALS, "tester pass123,654321\n");
    CPPUNIT_ASSERT(output.substr(0, 4) == "ERR ");
    CPPUNIT_ASSERT(output.find("Invalid credentials") != std::string::npos);
    CPPUNIT_ASSERT(output.find("BH") == std::string::npos);
}

void
TestBasicLdapAuth::testMainEmitsOk()
{
    const auto output = runHelperMain(LDAP_SUCCESS, "tester pass\n");
    CPPUNIT_ASSERT(output.substr(0, 2) == "OK");
}

void
TestBasicLdapAuth::testMainEmitsBhForInfraError()
{
    const auto output = runHelperMain(LDAP_CONNECT_ERROR, "tester pass\n");
    CPPUNIT_ASSERT(output.substr(0, 3) == "BH ");
}

void
TestBasicLdapAuth::testMainEmitsErrForCompareFalse()
{
    passwdattr = "userPassword";
    const auto output = runHelperMain(LDAP_SUCCESS, "tester pass\n", LDAP_COMPARE_FALSE);
    CPPUNIT_ASSERT(output.substr(0, 4) == "ERR ");
    CPPUNIT_ASSERT(output.find("Invalid credentials") != std::string::npos);
}

void
TestBasicLdapAuth::testMainEmitsOkForCompareTrue()
{
    passwdattr = "userPassword";
    const auto output = runHelperMain(LDAP_SUCCESS, "tester pass\n", LDAP_COMPARE_TRUE);
    CPPUNIT_ASSERT(output.substr(0, 2) == "OK");
}

void
TestBasicLdapAuth::testMainEmitsErrForMissingUser()
{
    searchfilter = "(uid=%s)";
    const auto output = runHelperMain(LDAP_SUCCESS, "tester pass\n");
    CPPUNIT_ASSERT(output.substr(0, 4) == "ERR ");
    CPPUNIT_ASSERT(output.find("Invalid credentials") != std::string::npos);
}

int
main(int argc, char *argv[])
{
    return TestProgram().run(argc, argv);
}
