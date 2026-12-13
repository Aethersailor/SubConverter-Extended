#ifndef CRON_H_INCLUDED
#define CRON_H_INCLUDED

struct Settings;

void prepareSchedule(Settings &next, const Settings &previous);
void cron_tick();

#endif // CRON_H_INCLUDED
