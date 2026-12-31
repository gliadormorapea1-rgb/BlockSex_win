!macro customInit
  ; Stop the previous service before NSIS replaces its executable files.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 3000
!macroend

!macro customInstall
  DetailPrint "Checking the shared .NET Desktop Runtime..."

  IfFileExists "$INSTDIR\resources\install-runtime.ps1" runtime_script_present
    MessageBox MB_ICONSTOP "ملف تجهيز بيئة التشغيل غير موجود. أُلغيت العملية."
    Abort
  runtime_script_present:

  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-runtime.ps1"'
  Pop $0
  StrCmp $0 "0" runtime_ready
    MessageBox MB_ICONSTOP "تعذر تثبيت بيئة تشغيل .NET المطلوبة. تأكد من اتصال الإنترنت ثم أعد المحاولة."
    Abort
  runtime_ready:

  DetailPrint "Installing Hisn Windows protection service..."

  ; extraResources are installed under $INSTDIR\resources.
  IfFileExists "$INSTDIR\resources\engine\Hisn.Engine.exe" engine_present
    MessageBox MB_ICONSTOP "ملف محرك الحماية غير موجود داخل ملفات التثبيت. أُلغيت العملية."
    Abort
  engine_present:

  ; Remove an older service registration first.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
  Sleep 2000

  ; The executable path must be quoted inside the service ImagePath.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" create HisnWindowsEngine binPath= $\"$INSTDIR\resources\engine\Hisn.Engine.exe$\" start= auto obj= LocalSystem DisplayName= "Hisn Windows Protection Engine"'
  Pop $0
  StrCmp $0 "0" service_created
    MessageBox MB_ICONSTOP "تعذر تسجيل خدمة الحماية (sc create). رمز الخطأ: $0"
    Abort
  service_created:

  nsExec::ExecToLog '"$SYSDIR\sc.exe" description HisnWindowsEngine "Hisn Windows native protection engine"'
  Pop $0

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failure HisnWindowsEngine reset= 86400 actions= restart/5000/restart/15000/restart/30000'
  Pop $0
  StrCmp $0 "0" recovery_configured
    MessageBox MB_ICONSTOP "تعذر إعداد الاستعادة التلقائية لخدمة الحماية. رمز الخطأ: $0"
    Abort
  recovery_configured:

  nsExec::ExecToLog '"$SYSDIR\sc.exe" failureflag HisnWindowsEngine 1'
  Pop $0

  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
  StrCmp $0 "0" service_start_requested
    MessageBox MB_ICONSTOP "تعذر تشغيل خدمة الحماية (sc start). رمز الخطأ: $0. راجع سجل Windows."
    Abort
  service_start_requested:
  Sleep 3000
  DetailPrint "Hisn Windows protection service start requested."
!macroend

!macro customUnInstall
  DetailPrint "Checking the shared .NET Desktop Runtime before uninstall..."
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\resources\install-runtime.ps1"'
  Pop $0
  StrCmp $0 "0" uninstall_runtime_ready
    MessageBox MB_ICONSTOP "تعذر تجهيز بيئة تشغيل التحقق من الإزالة. لم تتم إزالة البرنامج."
    Abort
  uninstall_runtime_ready:

  DetailPrint "Verifying administrator password before uninstall..."
  ExecWait '"$INSTDIR\resources\engine\Hisn.Engine.exe" --authorize-uninstall' $0
  StrCmp $0 "0" uninstall_authorized
  StrCmp $0 "2" uninstall_user_cancelled
  StrCmp $0 "3" uninstall_bad_password
  StrCmp $0 "5" uninstall_cleanup_cancelled
    MessageBox MB_ICONSTOP "تعذر إكمال التحقق أو الاتصال بخدمة الحماية. لم تتم إزالة Hisn Windows. رمز الخطأ: $0"
    Abort
  uninstall_bad_password:
    MessageBox MB_ICONSTOP "كلمة مرور المشرف غير صحيحة. لم تتم إزالة Hisn Windows."
    Abort
  uninstall_cleanup_cancelled:
    MessageBox MB_ICONSTOP "أُلغيت الإزالة لأن تنظيف إعدادات الحماية لم يكتمل."
    Abort
  uninstall_user_cancelled:
    Abort
  uninstall_authorized:

  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 2000
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend

; If setup is cancelled, or uninstall is cancelled before service removal,
; restore the installed service instead of leaving protection stopped.
Function .onGUIEnd
  ; If setup is cancelled, a missing service is harmless; a present one is restarted.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
FunctionEnd

!macro customUnInit
  ; A successful uninstall has already deleted the service; a cancelled one must restore it.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" start HisnWindowsEngine'
  Pop $0
!macroend
