// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 DiegoFHG

// stress: random operations with content checks, from threads that pass blocks to each other, with forks
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <malloc.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdint.h>
#define S 4096
static _Atomic(unsigned char*) sh[S]; static int bad;
typedef unsigned char u8;
static void chk(u8*p,size_t n,u8 v){for(size_t i=0;i<n;i+=(n>4096?97:1))if(p[i]!=v){__atomic_store_n(&bad,1,0);write(2,"CORRUPT\n",8);abort();}}
static size_t rs(unsigned*s){int k=rand_r(s)%100;if(k<70)return 16+rand_r(s)%500;if(k<95)return 16+rand_r(s)%40000;if(k<99)return 16+rand_r(s)%600000;return 16+rand_r(s)%6000000;}
static u8*mk(unsigned*s){size_t n=rs(s);u8*p;int k=rand_r(s)%10;size_t al=16;if(k==0){p=calloc(1,n);chk(p,n,0);}else if(k==1){al=1ul<<(4+rand_r(s)%10);if(posix_memalign((void**)&p,al,n))abort();}else p=malloc(n);
 if(!p||(uintptr_t)p%al||malloc_usable_size(p)<n){write(2,"BAD\n",4);abort();}u8 v=rand_r(s);*(size_t*)p=n;p[8]=v;memset(p+9,v,n-9);return p;}
static void ck(u8*p){chk(p+9,*(size_t*)p-9,p[8]);}
static void*th(void*a){unsigned s=(long)a*7919+1;for(int i=0;i<60000;i++){int j=rand_r(&s)%S;u8*p=0;int k=rand_r(&s)%8;if(k)p=mk(&s);p=__atomic_exchange_n((u8**)&sh[j],p,__ATOMIC_ACQ_REL);if(!p)continue;ck(p);
 if(rand_r(&s)%4==0){size_t o=*(size_t*)p,n=rs(&s);u8 v=p[8];u8*q=realloc(p,n);if(!q)abort();size_t m=o<n?o:n;chk(q+9,m-9,v);p=q;}free(p);
 if((long)a==0&&i%600==0){pid_t c=fork();if(!c){for(int z=0;z<50;z++){u8*x=mk(&s);ck(x);free(x);}_exit(0);}int st;waitpid(c,&st,0);if(st){write(2,"CHILD\n",6);abort();}}}return 0;}
int main(){pthread_t t[8];for(long i=0;i<8;i++)pthread_create(&t[i],0,th,(void*)i);for(int i=0;i<8;i++)pthread_join(t[i],0);
if(malloc(SIZE_MAX-100)||calloc(1ul<<40,1ul<<40))puts("OVERFLOW");void*z=malloc(0);if(!z)puts("ZERO");free(z);z=realloc(0,5);z=realloc(z,3000000);z=realloc(z,30000000);z=realloc(z,7);free(z);puts("stress ok");}
