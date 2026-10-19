#include "wireguard.h"
#include <assert.h>
#include <string.h>
void test_wireguard_state(void) {
    struct wireguard_peer peer={0};
    peer.next_keypair.valid=true;peer.next_keypair.receiving_valid=true;
    peer.next_keypair.local_index=7;peer.next_keypair.remote_index=42;
    struct wireguard_keypair *key=get_peer_keypair_for_idx(&peer,7);
    assert(key==&peer.next_keypair);
    /* A responder's first authenticated packet can be a zero-payload
     * keepalive at counter zero. Check replay before promoting that slot. */
    assert(wireguard_check_replay(key,0)); key->last_rx=123;
    keypair_update(&peer,key);
    key=get_peer_keypair_for_idx(&peer,7);
    assert(key==&peer.curr_keypair&&key->last_rx==123&&key->replay_counter==1);
    assert(!peer.next_keypair.valid);
    assert(!wireguard_check_replay(key,0));
    assert(wireguard_check_replay(key,2)&&key->replay_counter==3);
    assert(wireguard_check_replay(key,1)&&key->replay_counter==3); /* Valid out of order, must not roam to an old path. */
    assert(!wireguard_check_replay(key,1));
    assert(wireguard_check_replay(key,100));
    assert(!wireguard_check_replay(key,2));
    assert(!wireguard_check_replay(key,UINT64_MAX));
    assert(key->replay_counter==101);
}
