#pragma once

#define XSTR(s) STR(s)
#define STR(s) #s
#define XWSTR(s) WSTR(s)
#define WSTR(s) L ## #s
