!macro customInstall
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
  DetailPrint "Verifying administrator password before uninstall..."
  ExecWait '"$INSTDIR\resources\uninstall\Hisn.UninstallGuard.exe"' $0
  StrCmp $0 "0" uninstall_authorized
    MessageBox MB_ICONSTOP "لم يتم التحقق من كلمة المرور. تم إلغاء إزالة Hisn Windows."
    Abort
  uninstall_authorized:

  DetailPrint "Stopping Hisn Windows protection service..."
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop HisnWindowsEngine'
  Pop $0
  Sleep 2000
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete HisnWindowsEngine'
  Pop $0
!macroend
