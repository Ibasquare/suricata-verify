/*
 * Publish R-GOOSE or R-SV, version 2 of the session protocol, with an
 * HMAC-SHA256-128 signature and no encryption, through libiec61850.
 *
 * Usage: r_signed_publisher goose|sv <destination> <count>
 *
 * Author: Sami Ben Mariem
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "goose_publisher.h"
#include "hal_thread.h"
#include "hal_time.h"
#include "mms_value.h"
#include "r_session.h"
#include "sv_publisher.h"

static const char KEY[] = "0123456789ABCDEF0123456789ABCDEF";

static int
publish_goose(RSession session, int count)
{
    LinkedList values = LinkedList_create();
    MmsValue* position = MmsValue_newBitString(2);
    MmsValue_setBitStringFromInteger(position, 2); /* closed */
    MmsValue* trip = MmsValue_newBoolean(false);
    MmsValue* stamp = MmsValue_newUtcTimeByMsTime(Hal_getTimeInMs());
    LinkedList_add(values, position);
    LinkedList_add(values, trip);
    LinkedList_add(values, stamp);

    GoosePublisher publisher = GoosePublisher_createRemote(session, 0x3001);
    if (publisher == NULL)
        return 1;
    GoosePublisher_setGoCbRef(publisher, "SUB1PROT/LLN0$GO$gcbTrip");
    GoosePublisher_setDataSetRef(publisher, "SUB1PROT/LLN0$dsTrip");
    GoosePublisher_setGoID(publisher, "SUB1_TRIP");
    GoosePublisher_setConfRev(publisher, 2);
    GoosePublisher_setTimeAllowedToLive(publisher, 2000);

    for (int i = 0; i < count; i++) {
        if (i == count / 2) {
            /* The breaker trips: a new state. */
            MmsValue_setBoolean(trip, true);
            MmsValue_setBitStringFromInteger(position, 1); /* open */
            MmsValue_setUtcTimeMs(stamp, Hal_getTimeInMs());
            GoosePublisher_increaseStNum(publisher);
        }
        if (GoosePublisher_publish(publisher, values) == -1)
            printf("publish failed\n");
        Thread_sleep(100);
    }
    GoosePublisher_destroy(publisher);
    LinkedList_destroyDeep(values, (LinkedListValueDeleteFunction) MmsValue_delete);
    return 0;
}

static int
publish_sv(RSession session, int count)
{
    SVPublisher publisher = SVPublisher_createRemote(session, 0x4001);
    if (publisher == NULL)
        return 1;
    SVPublisher_ASDU asdu = SVPublisher_addASDU(publisher, "SUB1MU01/LLN0$MS$smv1", NULL, 1);
    /* A current and a voltage, each with its quality, as in 9-2LE. */
    int ia = SVPublisher_ASDU_addINT32(asdu);
    int iq = SVPublisher_ASDU_addQuality(asdu);
    int va = SVPublisher_ASDU_addINT32(asdu);
    int vq = SVPublisher_ASDU_addQuality(asdu);
    SVPublisher_ASDU_setSmpCntWrap(asdu, 4000);
    SVPublisher_setupComplete(publisher);
    /* Synchronised to a global clock; the buffer exists once set up. */
    SVPublisher_ASDU_setSmpSynch(asdu, 2);

    for (int i = 0; i < count; i++) {
        SVPublisher_ASDU_setINT32(asdu, ia, 1000 + i);
        SVPublisher_ASDU_setINT32(asdu, va, -2000 - i);
        SVPublisher_ASDU_setQuality(asdu, iq, QUALITY_VALIDITY_GOOD);
        SVPublisher_ASDU_setQuality(asdu, vq, QUALITY_VALIDITY_GOOD);
        SVPublisher_publish(publisher);
        SVPublisher_ASDU_increaseSmpCnt(asdu);
        Thread_sleep(50);
    }
    SVPublisher_destroy(publisher);
    return 0;
}

int
main(int argc, char** argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: %s goose|sv <destination> <count>\n", argv[0]);
        return 2;
    }
    RSession session = RSession_create();
    if (session == NULL)
        return 1;
    RSession_setLocalAddress(session, "0.0.0.0", 102);
    RSession_setRemoteAddress(session, argv[2], 102);
    RSession_addKey(session, 7, (uint8_t*) KEY, 32, R_SESSION_SEC_ALGO_NONE,
            R_SESSION_SIG_ALGO_HMAC_SHA256_128);
    RSession_setActiveKey(session, 7);
    if (RSession_start(session) != R_SESSION_ERROR_OK)
        printf("bind failed\n");

    int ret = 1;
    if (strcmp(argv[1], "goose") == 0)
        ret = publish_goose(session, atoi(argv[3]));
    else if (strcmp(argv[1], "sv") == 0)
        ret = publish_sv(session, atoi(argv[3]));

    RSession_destroy(session);
    return ret;
}
