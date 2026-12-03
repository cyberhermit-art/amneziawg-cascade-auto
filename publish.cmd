@echo off
rem Copyright (c) 2026 AACH
rem SPDX-License-Identifier: MIT
rem publish.cmd - отправляет программу на GitHub: ветку main и все теги версий.
rem Отправляются только новые теги и по одному: если отправить больше трёх сразу,
rem GitHub не запустит сборку релизов; опубликованные теги защищены и не меняются. Перед отправкой показывает коммиты, которые есть
rem на GitHub, но которых нет здесь (их отправка заменит), и спрашивает.
chcp 65001 >nul
setlocal
cd /d "%~dp0"

where git >nul 2>&1
if errorlevel 1 (
  echo Не найден Git. Установите Git for Windows: https://git-scm.com/download/win
  pause
  exit /b 1
)
if not exist ".git" (
  echo В этой папке нет истории git ^(скрытой папки .git^). Распакуйте архив полностью и запустите снова.
  pause
  exit /b 1
)

git remote get-url origin >nul 2>&1
if not errorlevel 1 goto have_remote
echo.
echo Укажите адрес репозитория на GitHub, например:
echo   https://github.com/cyberhermit-art/amneziawg-cascade-auto
set /p URL=Адрес: 
if "%URL%"=="" (
  echo Адрес не указан.
  pause
  exit /b 1
)
git remote add origin "%URL%"
:have_remote

for /f "delims=" %%u in ('git remote get-url origin') do set REMOTE=%%u
echo.
echo Репозиторий: %REMOTE%
echo ВНИМАНИЕ: содержимое репозитория на GitHub будет заменено этой версией
echo ^(правки, сделанные прямо на сайте GitHub, пропадут^).
choice /c YN /m "Продолжить"
if errorlevel 2 exit /b 0

echo.
echo == Сверяю с GitHub
git fetch -q origin main 2>nul
git rev-parse -q --verify refs/remotes/origin/main >nul 2>&1
if errorlevel 1 goto push_main
rem Коммиты, которые есть на GitHub, но которых нет в этой папке: их добавил кто-то
rem другой (например, другой помощник) или это старые версии переписанных коммитов.
rem После отправки их на GitHub не останется - показываем и спрашиваем.
set EXTRA=
for /f %%c in ('git rev-list HEAD..refs/remotes/origin/main') do set EXTRA=1
if not defined EXTRA goto push_main
echo.
echo На GitHub есть коммиты, которых нет в этой папке. После отправки их там не будет:
git --no-pager log --oneline HEAD..refs/remotes/origin/main
echo.
echo Если это чужие правки, которые нужно сохранить, ответьте N и сначала перенесите их сюда.
echo Если это прежние версии переписанных здесь коммитов, ответьте Y.
choice /c YN /m "Заменить"
if errorlevel 2 exit /b 0
:push_main

echo.
echo == Отправляю программу ^(ветка main^)
rem --force-with-lease: заменяет ветку, только если на GitHub она такая же, какой мы её
rem только что видели; если за эти секунды туда что-то добавили - отправка остановится.
git push --force-with-lease=main -u origin main
if errorlevel 1 goto fail

echo.
echo == Отправляю новые версии ^(теги^) по одной
rem Уже опубликованные теги не трогаем: на GitHub включены неизменяемые релизы
rem (их нельзя перезаписать), а по ним собраны релизы. Отправляем только новые.
rem Теги GitHub забираем к себе в отдельное место (refs/remote-tags), чтобы сверять
rem без findstr: его проверка конца строки не срабатывает на выводе git.
git fetch -q origin "+refs/tags/*:refs/remote-tags/*"
if errorlevel 1 goto fail
set NEWTAGS=
for /f "delims=" %%t in ('git tag -l "v*" --sort=v:refname') do (
  git show-ref --verify --quiet "refs/remote-tags/%%t"
  if errorlevel 1 (
    echo %%t
    git push origin "refs/tags/%%t"
    if errorlevel 1 goto fail
    set NEWTAGS=1
  )
)
if not defined NEWTAGS echo Новых версий нет - все теги уже на GitHub.

echo.
echo Готово. Сборка релизов идёт на GitHub: вкладка Actions ^(5-10 минут^),
echo затем готовые версии появятся в разделе Releases.
pause
exit /b 0

:fail
echo.
echo Не получилось. Проверьте адрес репозитория и что вы вошли в GitHub
echo ^(при первой отправке Git откроет окно входа в браузере^).
pause
exit /b 1
