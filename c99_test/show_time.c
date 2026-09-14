/*
 * show_time.c — 印出目前時間的簡易測試程式
 *
 * 目的:單純用來確認 C 語言開發環境(編譯器 + 執行)是否正常運作,
 *       只要能成功印出目前的日期時間,就代表環境足以執行 C 程式。
 */

#include <stdio.h>   /* 標準輸入輸出:printf */
#include <time.h>    /* 時間相關:time、localtime、strftime */

int main(void)
{
    time_t now;                          /* 儲存從 1970 年起算的秒數 */
    struct tm *local;                    /* 拆解後的本地時間結構 */
    char buffer[64];                     /* 存放格式化後的時間字串 */

    now = time(NULL);                    /* 取得目前系統時間 */
    local = localtime(&now);             /* 轉換為本地時區的年月日時分秒 */

    /* 依「年-月-日 時:分:秒」格式組成字串 */
    strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", local);

    printf("目前時間: %s\n", buffer);    /* 印出結果 */

    return 0;                            /* 正常結束 */
}
